"""Core network engine: configures upstream pools, load balancing, domain ipsets, client restrictions, tc, and UI DNAT."""
from __future__ import annotations

import datetime
import hashlib
import shlex
import time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from webui.dns_snooper import DNSSnooperProxy, resolve_domains_batch
from webui.docker_ctl import DockerController, EventLogger
from webui.metrics import MetricsStore
from webui.settings_store import VALID_DAYS, SettingsStore

CONTAINER_CASCADE_DIR = "/opt/mynet-cascade"


def _safe_tz(tz_name: str) -> datetime.tzinfo:
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, Exception):  # noqa: BLE001
        return datetime.timezone.utc


def is_within_schedule(schedule: dict[str, Any], tz_name: str, now_ts: float | None = None) -> bool:
    """Return True if client access is currently allowed according to schedule."""
    if not schedule.get("enabled"):
        return True
    tz = _safe_tz(tz_name)
    dt = datetime.datetime.fromtimestamp(now_ts or time.time(), tz)
    day_code = VALID_DAYS[dt.weekday()]
    allowed_days = schedule.get("days") or list(VALID_DAYS)

    start_s = str(schedule.get("start") or "00:00")
    end_s = str(schedule.get("end") or "23:59")
    sh, sm = (int(x) for x in start_s.split(":", 1))
    eh, em = (int(x) for x in end_s.split(":", 1))
    cur_min = dt.hour * 60 + dt.minute
    start_min = sh * 60 + sm
    end_min = eh * 60 + em

    if start_min <= end_min:
        return (day_code in allowed_days) and (start_min <= cur_min <= end_min)
    # Overnight window (e.g. 22:00 -> 07:00)
    if cur_min >= start_min:
        return day_code in allowed_days
    prev_day = VALID_DAYS[(dt.weekday() - 1) % 7]
    return prev_day in allowed_days


class CascadeEngine:
    """Builds and applies idempotent network configuration inside the AmneziaWG container."""

    def __init__(
        self,
        root_dir: Path,
        store: SettingsStore,
        docker_ctl: DockerController,
        metrics: MetricsStore,
        logger: EventLogger,
        dns_snooper: DNSSnooperProxy,
    ) -> None:
        self.root_dir = root_dir
        self.store = store
        self.docker = docker_ctl
        self.metrics = metrics
        self.logger = logger
        self.dns_snooper = dns_snooper

        # Track node health state for failover/weighted balancing
        self._healthy_nodes: dict[str, bool] = {}
        self._last_applied_container_id: str = ""
        self._last_gateway_ip: str = "10.8.1.1"
        self._last_ui_ip: str | None = None
        self._last_client_block_hash: str = ""

    @property
    def gateway_ip(self) -> str:
        return self._last_gateway_ip

    def push_dynamic_ips_to_ipset(self, group_ids: list[str], ips: list[str]) -> None:
        """Fast callback invoked by DNSSnooperProxy when new subdomain IPs are resolved."""
        cfg = self.store.get_raw()
        amz = self.docker.find_amnezia_container(cfg["system"]["container_name"])
        if not amz:
            return
        lines: list[str] = []
        for gid in group_ids:
            setname = f"dg_{gid}"
            lines.append(f"create {setname} hash:net -exist")
            for ip in ips:
                lines.append(f"add {setname} {ip} -exist")
        if lines:
            self.docker.exec_in(
                amz["name"],
                "ipset restore -exist 2>/dev/null || true",
                timeout=5,
                input_text="\n".join(lines) + "\n",
            )

    def evaluate_client_states(self, settings: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """Evaluate pause, quota, and schedule status for each client."""
        tz_name = settings["system"].get("timezone", "Europe/Moscow")
        states: dict[str, dict[str, Any]] = {}
        for pk, c in settings.get("clients", {}).items():
            r = c.get("restrictions") or {}
            reasons: list[str] = []
            if r.get("paused"):
                reasons.append("paused")

            q = r.get("quota") or {}
            limit_gb = float(q.get("limit_gb") or 0.0)
            limit_bytes = int(limit_gb * (1024**3)) if limit_gb > 0 else 0
            used_bytes = 0
            if limit_bytes > 0:
                used_bytes = self.metrics.get_client_period_usage(
                    pk,
                    str(q.get("period") or "monthly"),
                    tz_name,
                    int(q.get("offset_bytes") or 0),
                )
                if used_bytes >= limit_bytes:
                    reasons.append("quota")

            sch = r.get("schedule") or {}
            if not is_within_schedule(sch, tz_name):
                reasons.append("schedule")

            states[pk] = {
                "blocked": len(reasons) > 0,
                "reasons": reasons,
                "quota_used_bytes": used_bytes,
                "quota_limit_bytes": limit_bytes,
            }
        return states

    def expose_webui_only(self) -> dict[str, Any]:
        """Ensure http://<gateway_ip>:<ui_port> inside VPN forwards to mynet-ui even before cascade hops exist."""
        with self.docker.apply_lock:
            settings = self.store.get_raw()
            sys_cfg = settings["system"]
            amz = self.docker.find_amnezia_container(sys_cfg["container_name"])
            if not amz:
                return {"ok": False, "error": "Контейнер AmneziaWG не найден"}

            cname = amz["name"]
            awg0 = sys_cfg["awg0_if"]
            net_info = self.docker.discover_awg0_network(cname, awg0)
            gw_ip = net_info["gateway_ip"]
            subnet = net_info["client_subnet"]
            self._last_gateway_ip = gw_ip
            self.store.update_system_detected(client_subnet=subnet)

            ui_ip, amz_dns_ip = self.docker.ensure_shared_network_with_amnezia(amz)
            self._last_ui_ip = ui_ip
            self.dns_snooper.update_config(settings["domain_groups"], sys_cfg["dns_upstreams"], amz_dns_ip)

            if not ui_ip:
                return {"ok": False, "error": "Не удалось определить IP контейнера Web UI во внутренней сети Docker"}

            ui_port = int(sys_cfg["ui_port"])
            script = self._build_webui_dnat_snippet(awg0, subnet, gw_ip, ui_ip, ui_port, intercept_dns=False)
            res = self.docker.exec_in(cname, script, timeout=15)
            if res.returncode != 0:
                return {"ok": False, "error": res.stderr or res.stdout}
            return {
                "ok": True,
                "container": cname,
                "gateway_ip": gw_ip,
                "ui_port": ui_port,
                "ui_ip": ui_ip,
                "vpn_url": f"http://{gw_ip}:{ui_port}",
            }

    @staticmethod
    def _build_webui_dnat_snippet(
        awg0: str,
        subnet: str,
        gw_ip: str,
        ui_ip: str,
        ui_port: int,
        intercept_dns: bool = False,
    ) -> str:
        q_awg0 = shlex.quote(awg0)
        q_sub = shlex.quote(subnet)
        q_gw = shlex.quote(gw_ip)
        q_ui = shlex.quote(ui_ip)
        lines = [
            "set -e",
            "command -v iptables >/dev/null 2>&1 || (command -v apk >/dev/null 2>&1 && apk add --no-cache iptables ip6tables ipset curl >/dev/null)",
            # Create and hook custom chains idempotently
            "iptables -t mangle -N MYNET_UI_PRE 2>/dev/null || true",
            "iptables -t mangle -F MYNET_UI_PRE",
            f"iptables -t mangle -A MYNET_UI_PRE -i {q_awg0} -s {q_sub} -d {q_gw} -p tcp --dport {ui_port} -j RETURN",
            "iptables -t mangle -C PREROUTING -j MYNET_UI_PRE 2>/dev/null || iptables -t mangle -I PREROUTING 1 -j MYNET_UI_PRE",
            "iptables -t nat -N MYNET_NAT_PRE 2>/dev/null || true",
            "iptables -t nat -F MYNET_NAT_PRE",
            f"iptables -t nat -A MYNET_NAT_PRE -i {q_awg0} -s {q_sub} -d {q_gw} -p tcp --dport {ui_port} -j DNAT --to-destination {q_ui}:{ui_port}",
        ]
        if intercept_dns and ui_ip != "127.0.0.1":
            lines.extend(
                [
                    f"iptables -t nat -A MYNET_NAT_PRE -i {q_awg0} -s {q_sub} -p udp --dport 53 -j DNAT --to-destination {q_ui}:5353",
                    f"iptables -t nat -A MYNET_NAT_PRE -i {q_awg0} -s {q_sub} -p tcp --dport 53 -j DNAT --to-destination {q_ui}:5353",
                ]
            )
        lines.extend(
            [
                "iptables -t nat -C PREROUTING -j MYNET_NAT_PRE 2>/dev/null || iptables -t nat -I PREROUTING 1 -j MYNET_NAT_PRE",
                "iptables -t nat -N MYNET_UI_POST 2>/dev/null || true",
                "iptables -t nat -F MYNET_UI_POST",
                f"iptables -t nat -A MYNET_UI_POST -s {q_sub} -d {q_ui} -p tcp --dport {ui_port} -j MASQUERADE",
                f"iptables -t nat -A MYNET_UI_POST -s {q_sub} -d {q_ui} -p udp --dport 5353 -j MASQUERADE",
                f"iptables -t nat -A MYNET_UI_POST -s {q_sub} -d {q_ui} -p tcp --dport 5353 -j MASQUERADE",
                "iptables -t nat -C POSTROUTING -j MYNET_UI_POST 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j MYNET_UI_POST",
                "iptables -N MYNET_UI_FWD 2>/dev/null || true",
                "iptables -F MYNET_UI_FWD",
                f"iptables -A MYNET_UI_FWD -i {q_awg0} -s {q_sub} -d {q_ui} -p tcp --dport {ui_port} -j ACCEPT",
                f"iptables -A MYNET_UI_FWD -s {q_ui} -o {q_awg0} -p tcp --sport {ui_port} -m state --state RELATED,ESTABLISHED -j ACCEPT",
                f"iptables -A MYNET_UI_FWD -i {q_awg0} -s {q_sub} -d {q_ui} -p udp --dport 5353 -j ACCEPT",
                f"iptables -A MYNET_UI_FWD -s {q_ui} -o {q_awg0} -p udp --sport 5353 -j ACCEPT",
                f"iptables -A MYNET_UI_FWD -i {q_awg0} -s {q_sub} -d {q_ui} -p tcp --dport 5353 -j ACCEPT",
                f"iptables -A MYNET_UI_FWD -s {q_ui} -o {q_awg0} -p tcp --sport 5353 -m state --state RELATED,ESTABLISHED -j ACCEPT",
                "iptables -C FORWARD -j MYNET_UI_FWD 2>/dev/null || iptables -I FORWARD 1 -j MYNET_UI_FWD",
            ]
        )
        return "\n".join(lines) + "\n"

    @staticmethod
    def _node_index_from_if(ifname: str, fallback_idx: int) -> int:
        if ifname.startswith("awg") and ifname[3:].isdigit():
            val = int(ifname[3:])
            if 1 <= val <= 99:
                return val
        return fallback_idx

    def _active_nodes_for_tunnel(self, tun: dict[str, Any]) -> list[dict[str, Any]]:
        if not tun.get("enabled"):
            return []
        enabled_nodes = [
            n
            for n in tun.get("nodes", [])
            if n.get("enabled") and n.get("endpoint_ip") and n.get("endpoint_ip") != "CHANGE_ME"
        ]
        if not enabled_nodes:
            return []
        healthy = [n for n in enabled_nodes if self._healthy_nodes.get(n["id"], True)]
        # If all nodes appear unhealthy (e.g. cold boot before first handshake), keep enabled nodes active so handshakes can form
        chosen = healthy if healthy else enabled_nodes
        mode = tun.get("mode", "weighted")
        if mode in ("failover", "single"):
            return [chosen[0]]
        return chosen

    def apply_all(self, refresh_zones: bool = True, reason: str = "manual") -> dict[str, Any]:
        """Full idempotent synchronization of hops, pools, domain groups, client policies, tc, and UI DNAT."""
        with self.docker.apply_lock:
            t0 = time.time()
            settings = self.store.get_raw()
            sys_cfg = settings["system"]
            amz = self.docker.find_amnezia_container(sys_cfg["container_name"])
            if not amz:
                msg = "Контейнер AmneziaWG не запущен или не найден"
                self.logger.log("ERROR", "engine", msg)
                return {"ok": False, "error": msg}

            cname = amz["name"]
            awg0 = sys_cfg["awg0_if"]
            net_info = self.docker.discover_awg0_network(cname, awg0)
            gw_ip = net_info["gateway_ip"]
            subnet = net_info["client_subnet"]
            self._last_gateway_ip = gw_ip
            self.store.update_system_detected(client_subnet=subnet)

            # Sync discovered clients into settings.json
            probe = self.docker.read_awg_dump_and_clients(cname, awg0)
            self.store.merge_discovered_clients(probe.get("peers", []))
            settings = self.store.get_raw()

            ui_ip, amz_dns_ip = self.docker.ensure_shared_network_with_amnezia(amz)
            self._last_ui_ip = ui_ip
            self.dns_snooper.update_config(settings["domain_groups"], sys_cfg["dns_upstreams"], amz_dns_ip)

            has_domain_intercept = bool(sys_cfg.get("dns_intercept", True)) and any(
                g.get("enabled") and g.get("domains") for g in settings["domain_groups"]
            )

            # Collect all valid enabled upstream nodes across enabled tunnels
            all_enabled_nodes: list[dict[str, Any]] = []
            node_meta: dict[str, dict[str, Any]] = {}
            for idx, n in enumerate(
                [
                    node
                    for tun in settings["tunnels"]
                    if tun.get("enabled")
                    for node in tun.get("nodes", [])
                    if node.get("enabled") and node.get("endpoint_ip") and node.get("endpoint_ip") != "CHANGE_ME"
                ],
                start=1,
            ):
                conf_file = self.root_dir / n["conf_path"]
                if not conf_file.is_file():
                    self.logger.log("WARN", "engine", f"Пропущен узел {n['name']}: отсутствует файл {n['conf_path']}")
                    continue
                n_idx = self._node_index_from_if(n["interface"], idx)
                info = {
                    **n,
                    "table_id": 100 + n_idx,
                    "fwmark": f"0x{0x100 + n_idx:x}",
                    "fwmark_int": 0x100 + n_idx,
                    "rule_prio": 10000 + n_idx,
                    "host_conf_path": conf_file,
                }
                all_enabled_nodes.append(info)
                node_meta[n["id"]] = info

            # Prepare container directory and copy upstream configs + fallback zones
            self.docker.exec_in(cname, f"mkdir -p '{CONTAINER_CASCADE_DIR}/upstreams' '{CONTAINER_CASCADE_DIR}/zones'", timeout=10)
            for info in all_enabled_nodes:
                self.docker.copy_to(cname, info["host_conf_path"], f"{CONTAINER_CASCADE_DIR}/upstreams/{info['interface']}.conf")

            for zf in ("ru.zone.fallback", "youtube.zone.fallback"):
                zp = self.root_dir / "data" / zf
                if zp.is_file():
                    self.docker.copy_to(cname, zp, f"{CONTAINER_CASCADE_DIR}/zones/{zf}")

            # Resolve domain groups and assemble ipset files on host, then copy to container
            group_entries_map: dict[str, set[str]] = {}
            for g in settings["domain_groups"]:
                if not g.get("enabled"):
                    continue
                gid = g["id"]
                entries: set[str] = set(g.get("cidrs") or [])
                entries.update(self.dns_snooper.get_cached_ips(gid))

                # Read local zone_file if configured
                zf_rel = g.get("zone_file") or ""
                if zf_rel:
                    zf_path = self.root_dir / zf_rel
                    if zf_path.is_file():
                        for line in zf_path.read_text(encoding="utf-8", errors="replace").splitlines():
                            s = line.strip()
                            if s and not s.startswith("#"):
                                entries.add(s)

                # Resolve domains via DNS
                if g.get("domains"):
                    resolved_ips = resolve_domains_batch(g["domains"], sys_cfg["dns_upstreams"])
                    entries.update(resolved_ips)

                group_entries_map[gid] = entries
                zone_tmp = self.root_dir / "data" / f"dg_{gid}.zone"
                zone_tmp.write_text("\n".join(sorted(entries)) + ("\n" if entries else ""), encoding="utf-8")
                self.docker.copy_to(cname, zone_tmp, f"{CONTAINER_CASCADE_DIR}/zones/dg_{gid}.zone")

            client_states = self.evaluate_client_states(settings)
            script = self._generate_full_apply_script(
                settings=settings,
                awg0=awg0,
                subnet=subnet,
                gw_ip=gw_ip,
                ui_ip=ui_ip,
                ui_port=int(sys_cfg["ui_port"]),
                intercept_dns=has_domain_intercept,
                all_nodes=all_enabled_nodes,
                node_meta=node_meta,
                client_states=client_states,
                refresh_zones=refresh_zones,
            )

            plan_path = self.root_dir / "data" / "runtime_plan.sh"
            plan_path.write_text(script, encoding="utf-8", newline="\n")
            try:
                plan_path.chmod(0o600)
            except OSError:
                pass
            self.docker.copy_to(cname, plan_path, f"{CONTAINER_CASCADE_DIR}/runtime_plan.sh")

            res = self.docker.exec_in(
                cname,
                f"chmod 700 '{CONTAINER_CASCADE_DIR}/runtime_plan.sh' && sh '{CONTAINER_CASCADE_DIR}/runtime_plan.sh'",
                timeout=120,
            )
            elapsed = round(time.time() - t0, 2)
            out_log = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
            if res.returncode != 0:
                self.logger.log(
                    "ERROR",
                    "engine",
                    f"Ошибка применения настроек ({reason}) за {elapsed}с",
                    out_log.strip(),
                )
                return {"ok": False, "error": out_log.strip() or f"Exit code {res.returncode}"}

            self._last_applied_container_id = amz.get("full_id", amz["id"])
            self._last_client_block_hash = self._compute_client_block_hash(client_states)
            self.logger.log(
                "INFO",
                "engine",
                f"Настройки успешно применены ({reason}) в {cname} за {elapsed}с (узлов: {len(all_enabled_nodes)})",
                out_log.strip(),
            )
            return {
                "ok": True,
                "container": cname,
                "gateway_ip": gw_ip,
                "vpn_url": f"http://{gw_ip}:{sys_cfg['ui_port']}",
                "active_nodes": len(all_enabled_nodes),
                "elapsed_sec": elapsed,
                "output": out_log.strip(),
            }

    @staticmethod
    def _compute_client_block_hash(client_states: dict[str, dict[str, Any]]) -> str:
        raw = "|".join(f"{pk}:{int(st['blocked'])}:{','.join(st['reasons'])}" for pk, st in sorted(client_states.items()))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def reconcile_dynamic_policies(self, new_health: dict[str, bool] | None = None) -> bool:
        """Lightweight fast-path update when node health changes (failover) or client schedule/quota flips."""
        settings = self.store.get_raw()
        health_changed = False
        if new_health is not None:
            for nid, is_ok in new_health.items():
                if self._healthy_nodes.get(nid, True) != is_ok:
                    health_changed = True
            self._healthy_nodes.update(new_health)

        client_states = self.evaluate_client_states(settings)
        new_hash = self._compute_client_block_hash(client_states)
        blocks_changed = new_hash != self._last_client_block_hash

        if not health_changed and not blocks_changed:
            return False

        reason = "failover" if health_changed else "policy-schedule-quota"
        res = self.apply_all(refresh_zones=False, reason=reason)
        return bool(res.get("ok"))

    def is_cascade_intact_in_container(self, amz: dict[str, Any], settings: dict[str, Any]) -> bool:
        """Check if container was recreated or lost our MYNET chains / active hop interfaces."""
        full_id = amz.get("full_id", amz["id"])
        if self._last_applied_container_id and full_id != self._last_applied_container_id:
            return False

        expected_ifs = [
            n["interface"]
            for t in settings["tunnels"]
            if t.get("enabled")
            for n in t.get("nodes", [])
            if n.get("enabled") and n.get("endpoint_ip") and n.get("endpoint_ip") != "CHANGE_ME"
            and (self.root_dir / n["conf_path"]).is_file()
        ]
        checks = ["iptables -t nat -L MYNET_NAT_PRE >/dev/null 2>&1"]
        if expected_ifs:
            checks.append("iptables -t mangle -L MYNET_MANGLE >/dev/null 2>&1")
            for iface in expected_ifs:
                checks.append(f"ip link show {shlex.quote(iface)} >/dev/null 2>&1")
        res = self.docker.exec_in(amz["name"], " && ".join(checks), timeout=8)
        return res.returncode == 0

    def _generate_full_apply_script(
        self,
        settings: dict[str, Any],
        awg0: str,
        subnet: str,
        gw_ip: str,
        ui_ip: str | None,
        ui_port: int,
        intercept_dns: bool,
        all_nodes: list[dict[str, Any]],
        node_meta: dict[str, dict[str, Any]],
        client_states: dict[str, dict[str, Any]],
        refresh_zones: bool,
    ) -> str:
        sys_cfg = settings["system"]
        q_awg0 = shlex.quote(awg0)
        q_sub = shlex.quote(subnet)
        lines: list[str] = [
            "#!/bin/sh",
            "set -eu",
            f"CASCADE_DIR='{CONTAINER_CASCADE_DIR}'",
            "mkdir -p \"$CASCADE_DIR\" /opt/amnezia/awg",
            # Ensure packages in Alpine Amnezia container
            "for pkg_bin in ipset:ipset curl:curl iptables:iptables tc:iproute2-tc; do",
            "  bin_name=\"${pkg_bin%%:*}\"; pkg_name=\"${pkg_bin##*:}\"",
            "  if ! command -v \"$bin_name\" >/dev/null 2>&1; then",
            "    if command -v apk >/dev/null 2>&1; then apk add --no-cache \"$pkg_name\" >/dev/null 2>&1 || apk add --no-cache iproute2 >/dev/null 2>&1 || true; fi",
            "  fi",
            "done",
        ]

        # 1. Web UI DNAT + optional DNS intercept
        if ui_ip:
            lines.append(self._build_webui_dnat_snippet(awg0, subnet, gw_ip, ui_ip, ui_port, intercept_dns=intercept_dns))

        # 2. Tear down stale hop interfaces awg1..awg99 not in all_nodes
        active_if_set = {n["interface"] for n in all_nodes}
        active_if_words = " ".join(sorted(active_if_set))
        lines.extend(
            [
                f"ACTIVE_IFS='{active_if_words}'",
                "for dev in $(ip -o link show | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -E '^awg[1-9][0-9]*$' || true); do",
                "  keep=0",
                "  for a in $ACTIVE_IFS; do [ \"$a\" = \"$dev\" ] && keep=1 && break; done",
                "  if [ \"$keep\" = \"0\" ]; then",
                "    echo \"Bringing down removed hop $dev...\"",
                "    awg-quick down \"/opt/amnezia/awg/${dev}.conf\" 2>/dev/null || awg-quick down \"$dev\" 2>/dev/null || ip link del \"$dev\" 2>/dev/null || true",
                "    rm -f \"/opt/amnezia/awg/${dev}.conf\"",
                "  fi",
                "done",
            ]
        )

        # 3. Determine WAN interface & gateway BEFORE touching policy routes
        probe_ip = all_nodes[0]["endpoint_ip"] if all_nodes else "77.88.55.242"
        lines.extend(
            [
                "WAN_IF=$(ip -4 route show table main default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}')",
                "WAN_GW=$(ip -4 route show table main default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"via\"){print $(i+1); exit}}')",
                f"if [ -z \"$WAN_IF\" ]; then EP_RT=$(ip -4 route get {shlex.quote(probe_ip)} 2>/dev/null | head -1 || true); "
                "WAN_IF=$(printf '%s' \"$EP_RT\" | sed -nE 's/.* dev ([^ ]+).*/\\1/p'); "
                "WAN_GW=$(printf '%s' \"$EP_RT\" | sed -nE 's/.* via ([^ ]+).*/\\1/p'); fi",
                "pin_ep() {",
                "  ep=\"$1\"",
                "  [ -n \"$WAN_IF\" ] || return 0",
                "  if [ -n \"$WAN_GW\" ]; then",
                "    ip route replace \"$ep\" via \"$WAN_GW\" dev \"$WAN_IF\" 2>/dev/null || ip route replace \"$ep\" via \"$WAN_GW\" dev \"$WAN_IF\" onlink || true",
                "  else",
                "    ip route replace \"$ep\" dev \"$WAN_IF\" || true",
                "  fi",
                "}",
            ]
        )

        # 4. Bring up active hop interfaces (only recreate if conf changed or link missing -> zero downtime!)
        for info in all_nodes:
            iface = info["interface"]
            src_c = f"$CASCADE_DIR/upstreams/{iface}.conf"
            dst_c = f"/opt/amnezia/awg/{iface}.conf"
            ep_ip = info["endpoint_ip"]
            lines.extend(
                [
                    f"pin_ep {shlex.quote(ep_ip)}",
                    f"grep -vE '^[[:space:]]*[Ii][2-5][[:space:]]*=[[:space:]]*$' \"{src_c}\" > \"{dst_c}.new\"",
                    f"chmod 600 \"{dst_c}.new\"",
                    f"if [ -f \"{dst_c}\" ] && cmp -s \"{dst_c}.new\" \"{dst_c}\" && awg show '{iface}' >/dev/null 2>&1; then",
                    f"  rm -f \"{dst_c}.new\"",
                    "else",
                    f"  echo \"Configuring hop interface {iface} ({ep_ip})...\"",
                    f"  awg-quick down \"{dst_c}\" 2>/dev/null || awg-quick down '{iface}' 2>/dev/null || true",
                    f"  mv -f \"{dst_c}.new\" \"{dst_c}\"",
                    f"  chmod 600 \"{dst_c}\"",
                    f"  awg-quick up \"{dst_c}\"",
                    "fi",
                    f"ip route replace default dev '{iface}' table '{info['table_id']}'",
                    f"while ip rule del priority '{info['rule_prio']}' 2>/dev/null; do :; done",
                    f"ip rule add fwmark '{info['fwmark']}' table '{info['table_id']}' priority '{info['rule_prio']}'",
                ]
            )

        # Clean up unused policy rules in range 10001..10099
        used_prios = " ".join(str(n["rule_prio"]) for n in all_nodes)
        lines.extend(
            [
                f"USED_PRIOS='{used_prios}'",
                "for pr in $(ip rule show | awk -F: '{print $1}' | awk '$1>=10001 && $1<=10099 {print $1}' || true); do",
                "  keep=0",
                "  for up in $USED_PRIOS; do [ \"$up\" = \"$pr\" ] && keep=1 && break; done",
                "  [ \"$keep\" = \"0\" ] && ip rule del priority \"$pr\" 2>/dev/null || true",
                "done",
            ]
        )

        # 5. Disable IPv6 client forwarding leak
        lines.extend(
            [
                "sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true",
                "sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true",
                f"if command -v ip6tables >/dev/null 2>&1; then ip6tables -C FORWARD -i {q_awg0} -j DROP 2>/dev/null || ip6tables -I FORWARD 1 -i {q_awg0} -j DROP; fi",
            ]
        )

        # 6. Fast atomic ipset loading helper using `ipset restore`
        lines.extend(
            [
                "load_ipset_fast() {",
                "  sname=\"$1\"; fpath=\"$2\"",
                "  ipset create \"$sname\" hash:net -exist",
                "  ipset create \"${sname}_tmp\" hash:net -exist",
                "  ipset flush \"${sname}_tmp\"",
                "  if [ -s \"$fpath\" ]; then",
                "    (echo \"create ${sname}_tmp hash:net -exist\"; awk '!/^[[:space:]]*(#|$)/ {gsub(/\\r/,\"\"); print \"add \" s \" \" $1 \" -exist\"}' s=\"${sname}_tmp\" \"$fpath\") | ipset restore -exist",
                "  fi",
                "  ipset swap \"${sname}_tmp\" \"$sname\"",
                "  ipset destroy \"${sname}_tmp\"",
                "}",
            ]
        )

        # Download/refresh RU ipset
        ru_url = shlex.quote(sys_cfg.get("ru_zone_url") or "")
        ru_fb_url = shlex.quote(sys_cfg.get("ru_zone_fallback_url") or "")
        if refresh_zones:
            lines.extend(
                [
                    "if [ ! -s \"$CASCADE_DIR/ru.zone\" ] || [ \"1\" = \"1\" ]; then",
                    f"  if [ -n {ru_url} ] && curl -fsS --retry 2 --connect-timeout 8 -o \"$CASCADE_DIR/ru.zone.tmp\" {ru_url} && [ -s \"$CASCADE_DIR/ru.zone.tmp\" ]; then",
                    "    mv -f \"$CASCADE_DIR/ru.zone.tmp\" \"$CASCADE_DIR/ru.zone\"",
                    f"  elif [ -n {ru_fb_url} ] && curl -fsS --retry 2 --connect-timeout 8 -o \"$CASCADE_DIR/ru.zone.tmp\" {ru_fb_url} && [ -s \"$CASCADE_DIR/ru.zone.tmp\" ]; then",
                    "    mv -f \"$CASCADE_DIR/ru.zone.tmp\" \"$CASCADE_DIR/ru.zone\"",
                    "  elif [ -s \"$CASCADE_DIR/zones/ru.zone.fallback\" ]; then",
                    "    cp -f \"$CASCADE_DIR/zones/ru.zone.fallback\" \"$CASCADE_DIR/ru.zone\"",
                    "  fi",
                    "  rm -f \"$CASCADE_DIR/ru.zone.tmp\"",
                    "fi",
                ]
            )
        lines.extend(
            [
                "if [ -s \"$CASCADE_DIR/ru.zone\" ]; then load_ipset_fast ru \"$CASCADE_DIR/ru.zone\"; else ipset create ru hash:net -exist; fi",
            ]
        )

        # Load domain group ipsets (fetching optional remote zone_url too)
        for g in settings["domain_groups"]:
            if not g.get("enabled"):
                continue
            gid = g["id"]
            z_url = g.get("zone_url") or (sys_cfg.get("youtube_zone_url") if gid == "youtube" else "")
            local_f = f"$CASCADE_DIR/zones/dg_{gid}.zone"
            if z_url and refresh_zones:
                lines.extend(
                    [
                        f"if curl -fsS --retry 1 --connect-timeout 8 -o \"{local_f}.url\" {shlex.quote(z_url)} && [ -s \"{local_f}.url\" ]; then",
                        f"  cat \"{local_f}.url\" >> \"{local_f}\"",
                        f"  rm -f \"{local_f}.url\"",
                        "fi",
                    ]
                )
            lines.append(f"load_ipset_fast 'dg_{gid}' \"{local_f}\"")
            # Keep backward-compatible alias `youtube` ipset when gid == youtube
            if gid == "youtube":
                lines.append(f"load_ipset_fast 'youtube' \"{local_f}\"")

        # 7. Build custom mangle pool chains MYNET_POOL_<tid> (CONNMARK sticky weighted balancing / failover)
        lines.extend(
            [
                "iptables -t mangle -N MYNET_MANGLE 2>/dev/null || true",
                "iptables -t mangle -F MYNET_MANGLE",
            ]
        )

        pool_has_nodes: dict[str, bool] = {}
        healthy_marks: list[str] = []

        for tun in settings["tunnels"]:
            tid = tun["id"]
            chain = f"MYNET_P_{tid[:18]}"
            lines.extend(
                [
                    f"iptables -t mangle -N {chain} 2>/dev/null || true",
                    f"iptables -t mangle -F {chain}",
                ]
            )
            chosen_nodes = [node_meta[n["id"]] for n in self._active_nodes_for_tunnel(tun) if n["id"] in node_meta]
            if not chosen_nodes:
                pool_has_nodes[tid] = False
                continue

            pool_has_nodes[tid] = True
            for cn in chosen_nodes:
                if cn["fwmark"] not in healthy_marks:
                    healthy_marks.append(cn["fwmark"])

            if len(chosen_nodes) == 1:
                only = chosen_nodes[0]
                lines.append(f"iptables -t mangle -A {chain} -m mark --mark 0 -j MARK --set-mark {only['fwmark']}")
                lines.append(f"iptables -t mangle -A {chain} -m conntrack --ctstate NEW -j CONNMARK --save-mark 2>/dev/null || true")
            else:
                # Conditional probability across healthy weighted nodes + fallback to last node
                rem_weight = sum(int(n["weight"]) for n in chosen_nodes)
                for idx_n, cn in enumerate(chosen_nodes):
                    w = int(cn["weight"])
                    if idx_n < len(chosen_nodes) - 1 and rem_weight > 0:
                        prob = max(0.0001, min(0.9999, w / rem_weight))
                        rem_weight -= w
                        lines.append(
                            f"iptables -t mangle -A {chain} -m mark --mark 0 -m statistic --mode random --probability {prob:.6f} -j MARK --set-mark {cn['fwmark']} "
                            f"|| iptables -t mangle -A {chain} -m mark --mark 0 -j MARK --set-mark {cn['fwmark']}"
                        )
                    else:
                        lines.append(f"iptables -t mangle -A {chain} -m mark --mark 0 -j MARK --set-mark {cn['fwmark']}")
                lines.append(f"iptables -t mangle -A {chain} -m conntrack --ctstate NEW -j CONNMARK --save-mark 2>/dev/null || true")

        # Populate MYNET_MANGLE:
        # a) VPN LAN peer-to-peer stays on Server1
        lines.append(f"iptables -t mangle -A MYNET_MANGLE -d {q_sub} -j RETURN")

        # b) Restore sticky CONNMARK only if it matches a currently healthy active hop!
        for hm in healthy_marks:
            lines.append(f"iptables -t mangle -A MYNET_MANGLE -m connmark --mark {hm} -j CONNMARK --restore-mark 2>/dev/null || true")
            lines.append(f"iptables -t mangle -A MYNET_MANGLE -m mark --mark {hm} -j RETURN")

        # c) Per-client custom mangle routing overrides
        for pk, c in settings.get("clients", {}).items():
            cip = c.get("ip")
            if not cip or client_states.get(pk, {}).get("blocked"):
                continue
            r = c.get("restrictions") or {}
            # Per-client domain group overrides first
            for gid, act in (r.get("group_routes") or {}).items():
                if act == "direct":
                    lines.append(f"iptables -t mangle -A MYNET_MANGLE -s {shlex.quote(cip)} -m set --match-set 'dg_{gid}' dst -j RETURN")
                elif act.startswith("tunnel:"):
                    tid = act.split(":", 1)[1]
                    if pool_has_nodes.get(tid):
                        lines.append(f"iptables -t mangle -A MYNET_MANGLE -s {shlex.quote(cip)} -m set --match-set 'dg_{gid}' dst -j MYNET_P_{tid[:18]}")
            # Per-client default route override
            def_rt = r.get("default_route", "inherit")
            if def_rt in ("direct", "ru_only"):
                lines.append(f"iptables -t mangle -A MYNET_MANGLE -s {shlex.quote(cip)} -j RETURN")
            elif def_rt.startswith("tunnel:"):
                tid = def_rt.split(":", 1)[1]
                if pool_has_nodes.get(tid):
                    # Still keep RU direct unless user explicitly disables RU? Wait: explicit tunnel:<id> on client routes foreign or all?
                    # Keep RU direct first for convenience? No — if user explicitly chooses "Весь трафик через туннель X" for a client, send it through tunnel X!
                    lines.append(f"iptables -t mangle -A MYNET_MANGLE -s {shlex.quote(cip)} -j MYNET_P_{tid[:18]}")
                    lines.append(f"iptables -t mangle -A MYNET_MANGLE -s {shlex.quote(cip)} -j RETURN")

        # d) Global RU direct rule
        lines.append("iptables -t mangle -A MYNET_MANGLE -m set --match-set ru dst -j RETURN")

        # e) Global domain groups in priority order
        for g in settings["domain_groups"]:
            if not g.get("enabled"):
                continue
            gid = g["id"]
            act = g.get("action", "none")
            if act == "direct":
                lines.append(f"iptables -t mangle -A MYNET_MANGLE -m set --match-set 'dg_{gid}' dst -j RETURN")
            elif act.startswith("tunnel:"):
                tid = act.split(":", 1)[1]
                if pool_has_nodes.get(tid):
                    lines.append(f"iptables -t mangle -A MYNET_MANGLE -m set --match-set 'dg_{gid}' dst -j MYNET_P_{tid[:18]}")
                    lines.append(f"iptables -t mangle -A MYNET_MANGLE -m set --match-set 'dg_{gid}' dst -j RETURN")

        # f) Default foreign tunnel
        default_tun = next((t for t in settings["tunnels"] if t.get("is_default")), None)
        if default_tun and pool_has_nodes.get(default_tun["id"]):
            lines.append(f"iptables -t mangle -A MYNET_MANGLE -j MYNET_P_{default_tun['id'][:18]}")

        # Hook MYNET_MANGLE right after MYNET_UI_PRE (and clean up any legacy inline amnezia-cascad rules if upgrading live)
        if all_nodes:
            lines.extend(
                [
                    f"while iptables -t mangle -D PREROUTING -i {q_awg0} -s {q_sub} -j MARK --set-mark 0x1 2>/dev/null; do :; done",
                    f"while iptables -t mangle -D PREROUTING -i {q_awg0} -s {q_sub} -m set --match-set youtube dst -j MARK --set-mark 0x2 2>/dev/null; do :; done",
                    "ip rule del priority 10000 2>/dev/null || true",
                    "ip rule del priority 9990 2>/dev/null || true",
                ]
            )
        lines.extend(
            [
                f"while iptables -t mangle -D PREROUTING -i {q_awg0} -s {q_sub} -j MYNET_MANGLE 2>/dev/null; do :; done",
                f"if iptables -t mangle -C PREROUTING -j MYNET_UI_PRE 2>/dev/null; then iptables -t mangle -I PREROUTING 2 -i {q_awg0} -s {q_sub} -j MYNET_MANGLE; else iptables -t mangle -I PREROUTING 1 -i {q_awg0} -s {q_sub} -j MYNET_MANGLE; fi",
            ]
        )

        # 8. NAT POSTROUTING for all active hop interfaces
        lines.extend(
            [
                "iptables -t nat -N MYNET_NAT_POST 2>/dev/null || true",
                "iptables -t nat -F MYNET_NAT_POST",
            ]
        )
        for info in all_nodes:
            lines.append(f"iptables -t nat -A MYNET_NAT_POST -s {q_sub} -o {shlex.quote(info['interface'])} -j MASQUERADE")
        lines.append("iptables -t nat -C POSTROUTING -j MYNET_NAT_POST 2>/dev/null || iptables -t nat -A POSTROUTING -j MYNET_NAT_POST")

        # 9. Filter FORWARD: client blocks, group blocks, and hop forwarding
        lines.extend(
            [
                "iptables -N MYNET_FORWARD 2>/dev/null || true",
                "iptables -F MYNET_FORWARD",
                f"iptables -A MYNET_FORWARD -i {q_awg0} -o {q_awg0} -j ACCEPT",
            ]
        )

        for pk, c in settings.get("clients", {}).items():
            cip = c.get("ip")
            if not cip:
                continue
            q_cip = shlex.quote(cip)
            st = client_states.get(pk, {})
            r = c.get("restrictions") or {}
            if st.get("blocked"):
                lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -s {q_cip} -j REJECT")
                continue
            if r.get("default_route") == "ru_only":
                lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -s {q_cip} -m set ! --match-set ru dst -j REJECT")
            for bg in r.get("blocked_groups") or []:
                lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -s {q_cip} -m set --match-set 'dg_{bg}' dst -j REJECT")
            for gid, act in (r.get("group_routes") or {}).items():
                if act == "block":
                    lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -s {q_cip} -m set --match-set 'dg_{gid}' dst -j REJECT")

        for g in settings["domain_groups"]:
            if g.get("enabled") and g.get("action") == "block":
                lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -m set --match-set 'dg_{g['id']}' dst -j REJECT")

        for info in all_nodes:
            q_if = shlex.quote(info["interface"])
            lines.append(f"iptables -A MYNET_FORWARD -i {q_awg0} -o {q_if} -j ACCEPT")
            lines.append(f"iptables -A MYNET_FORWARD -i {q_if} -o {q_awg0} -m state --state RELATED,ESTABLISHED -j ACCEPT")

        # Insert MYNET_FORWARD right after MYNET_UI_FWD (position 2 if MYNET_UI_FWD is 1)
        lines.extend(
            [
                "while iptables -D FORWARD -j MYNET_FORWARD 2>/dev/null; do :; done",
                "if iptables -C FORWARD -j MYNET_UI_FWD 2>/dev/null; then iptables -I FORWARD 2 -j MYNET_FORWARD; else iptables -I FORWARD 1 -j MYNET_FORWARD; fi",
            ]
        )

        # 10. Bandwidth rate limits (`tc` HTB on awg0 egress for download + ingress police for upload)
        lines.extend(
            [
                "if command -v tc >/dev/null 2>&1; then",
                f"  tc qdisc del dev {q_awg0} root 2>/dev/null || true",
                f"  tc qdisc del dev {q_awg0} ingress 2>/dev/null || true",
            ]
        )
        dl_clients: list[tuple[int, str, float]] = []
        ul_clients: list[tuple[int, str, float]] = []
        cid_counter = 10
        for _pk, c in settings.get("clients", {}).items():
            cip = c.get("ip")
            if not cip:
                continue
            rl = (c.get("restrictions") or {}).get("rate_limit") or {}
            dl = float(rl.get("download_mbps") or 0.0)
            ul = float(rl.get("upload_mbps") or 0.0)
            if dl > 0:
                cid_counter += 1
                dl_clients.append((cid_counter, cip, dl))
            if ul > 0:
                cid_counter += 1
                ul_clients.append((cid_counter, cip, ul))

        if dl_clients:
            lines.extend(
                [
                    f"  tc qdisc add dev {q_awg0} root handle 1: htb default 999 2>/dev/null || true",
                    f"  tc class add dev {q_awg0} parent 1: classid 1:999 htb rate 10000mbit ceil 10000mbit 2>/dev/null || true",
                ]
            )
            for cls_id, cip, mbps in dl_clients:
                kbit = max(64, int(mbps * 1000))
                lines.append(
                    f"  tc class add dev {q_awg0} parent 1: classid 1:{cls_id} htb rate {kbit}kbit ceil {kbit}kbit 2>/dev/null || true"
                )
                lines.append(
                    f"  tc filter add dev {q_awg0} protocol ip parent 1:0 prio 1 u32 match ip dst {shlex.quote(cip)}/32 flowid 1:{cls_id} 2>/dev/null || true"
                )

        if ul_clients:
            lines.append(f"  tc qdisc add dev {q_awg0} handle ffff: ingress 2>/dev/null || true")
            for cls_id, cip, mbps in ul_clients:
                kbit = max(64, int(mbps * 1000))
                burst_kb = max(32, int(kbit / 8))
                lines.append(
                    f"  tc filter add dev {q_awg0} parent ffff: protocol ip prio {cls_id} u32 match ip src {shlex.quote(cip)}/32 "
                    f"police rate {kbit}kbit burst {burst_kb}k drop flowid :1 2>/dev/null || true"
                )

        lines.extend(
            [
                "fi",
                "echo \"OK: runtime plan applied (WAN=${WAN_IF:-?})\"",
            ]
        )
        return "\n".join(lines) + "\n"
