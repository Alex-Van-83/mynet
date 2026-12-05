"""Background workers: Docker container recreate watcher, metrics sampler, node health failover, and schedule/quota enforcer."""
from __future__ import annotations

import json
import subprocess
import threading
import time
from typing import Any

from webui.docker_ctl import DockerController, EventLogger
from webui.engine import CascadeEngine
from webui.metrics import MetricsStore
from webui.settings_store import SettingsStore


class BackgroundMonitor:
    """Coordinates periodic telemetry, health checks, quota/schedule enforcement, and Docker events."""

    def __init__(
        self,
        store: SettingsStore,
        docker_ctl: DockerController,
        metrics: MetricsStore,
        engine: CascadeEngine,
        logger: EventLogger,
    ) -> None:
        self.store = store
        self.docker = docker_ctl
        self.metrics = metrics
        self.engine = engine
        self.logger = logger

        self._stop_event = threading.Event()
        self._state_lock = threading.RLock()
        self._latest_ipsets: dict[str, int] = {}
        self._latest_mangle: list[dict[str, Any]] = []
        self._latest_container: dict[str, Any] | None = None
        self._node_boot_ts: dict[str, float] = {}

    def get_cached_diagnostics(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "container": self._latest_container,
                "ipsets": dict(self._latest_ipsets),
                "mangle_rules": list(self._latest_mangle),
            }

    def start(self) -> None:
        threading.Thread(target=self._initial_boot_sync, name="boot-sync", daemon=True).start()
        threading.Thread(target=self._monitor_loop, name="metrics-health-loop", daemon=True).start()
        threading.Thread(target=self._docker_events_loop, name="docker-events-watcher", daemon=True).start()

    def _initial_boot_sync(self) -> None:
        time.sleep(1.0)
        if not self.docker.docker_available():
            self.logger.log("WARN", "watcher", "Docker socket недоступен — работа в автономном режиме редактирования конфига")
            return
        settings = self.store.get_raw()
        amz = self.docker.find_amnezia_container(settings["system"]["container_name"])
        if not amz:
            self.logger.log("WARN", "watcher", "Контейнер AmneziaWG пока не обнаружен — ожидание запуска...")
            return

        # Always expose Web UI inside VPN immediately; if tunnels have nodes, apply full cascade
        has_nodes = any(
            n.get("enabled") and n.get("endpoint_ip") and n.get("endpoint_ip") != "CHANGE_ME"
            for t in settings["tunnels"]
            if t.get("enabled")
            for n in t.get("nodes", [])
        )
        if has_nodes and settings["system"].get("auto_reapply_watcher", True):
            self.engine.apply_all(refresh_zones=True, reason="startup")
        else:
            res = self.engine.expose_webui_only()
            if res.get("ok"):
                self.logger.log("INFO", "watcher", f"Проброс Web UI активирован: {res.get('vpn_url')}")
            probe = self.docker.read_awg_dump_and_clients(amz["name"], settings["system"]["awg0_if"])
            self.store.merge_discovered_clients(probe.get("peers", []))

    def _docker_events_loop(self) -> None:
        """Watch Docker container start/restart events to auto-recover cascade after Amnezia updates."""
        while not self._stop_event.is_set():
            if not self.docker.docker_available():
                time.sleep(10)
                continue
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    [
                        "docker",
                        "events",
                        "--filter",
                        "type=container",
                        "--filter",
                        "event=start",
                        "--filter",
                        "event=restart",
                        "--format",
                        "{{json .}}",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop_event.is_set():
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:  # noqa: BLE001
                        continue
                    attrs = (ev.get("Actor") or {}).get("Attributes") or {}
                    cname = str(attrs.get("name") or "")
                    if not cname or "mynet" in cname:
                        continue
                    if "amnezia" in cname or "awg" in cname:
                        self._on_amnezia_container_event(cname, str(ev.get("Action") or "start"))
            except Exception:  # noqa: BLE001
                pass
            finally:
                if proc is not None:
                    try:
                        proc.terminate()
                    except Exception:  # noqa: BLE001
                        pass
            time.sleep(5)

    def _on_amnezia_container_event(self, cname: str, action: str) -> None:
        settings = self.store.get_raw()
        if not settings["system"].get("auto_reapply_watcher", True):
            return
        self.logger.log("INFO", "watcher", f"Обнаружено событие Docker '{action}' контейнера {cname}, ожидание готовности awg0...")
        awg0 = settings["system"]["awg0_if"]
        for _ in range(20):
            res = self.docker.exec_in(cname, f"ip link show '{awg0}' >/dev/null 2>&1", timeout=5)
            if res.returncode == 0:
                break
            time.sleep(2)
        self.engine.apply_all(refresh_zones=False, reason=f"amnezia-{action}")

    def _monitor_loop(self) -> None:
        last_check_reconcile = 0.0
        while not self._stop_event.is_set():
            try:
                self.sample_once(check_integrity=(time.time() - last_check_reconcile >= 20.0))
                if time.time() - last_check_reconcile >= 20.0:
                    last_check_reconcile = time.time()
            except Exception as exc:  # noqa: BLE001
                self.logger.log("WARN", "watcher", f"Ошибка цикла мониторинга: {exc}")
            time.sleep(10.0)

    def sample_once(self, check_integrity: bool = False) -> None:
        if not self.docker.docker_available():
            return
        settings = self.store.get_raw()
        sys_cfg = settings["system"]
        amz = self.docker.find_amnezia_container(sys_cfg["container_name"])
        with self._state_lock:
            self._latest_container = amz
        if not amz:
            return

        cname = amz["name"]
        awg0 = sys_cfg["awg0_if"]

        if check_integrity and sys_cfg.get("auto_reapply_watcher", True):
            if not self.engine.is_cascade_intact_in_container(amz, settings):
                self.logger.log("INFO", "watcher", f"Обнаружен сброс правил в {cname} (обновление/рестарт Amnezia) — авто-восстановление")
                self.engine.apply_all(refresh_zones=False, reason="auto-heal")
                settings = self.store.get_raw()

        probe = self.docker.read_awg_dump_and_clients(cname, awg0)
        with self._state_lock:
            self._latest_ipsets = probe.get("ipsets", {})
            self._latest_mangle = probe.get("mangle_rules", [])

        peers = probe.get("peers", [])
        if peers:
            new_cnt, _ = self.store.merge_discovered_clients(peers)
            if new_cnt > 0:
                self.logger.log("INFO", "clients", f"Автоматически добавлено новых клиентов из Amnezia: {new_cnt}")
                settings = self.store.get_raw()

        now_i = int(time.time())
        now_f = time.time()
        max_hs_age = int(sys_cfg.get("handshake_max_age_sec") or 180)
        ifaces_dump = probe.get("interfaces", {})

        nodes_state: list[dict[str, Any]] = []
        new_health: dict[str, bool] = {}

        for tun in settings["tunnels"]:
            tid = tun["id"]
            for n in tun.get("nodes", []):
                nid = n["id"]
                iface = n["interface"]
                enabled = bool(tun.get("enabled") and n.get("enabled") and n.get("endpoint_ip") != "CHANGE_ME")
                if_info = ifaces_dump.get(iface)
                rx_b = 0
                tx_b = 0
                hs = 0
                present = if_info is not None
                if if_info and if_info.get("peers"):
                    p0 = if_info["peers"][0]
                    rx_b = int(p0.get("rx_bytes") or 0)
                    tx_b = int(p0.get("tx_bytes") or 0)
                    hs = int(p0.get("latest_handshake") or 0)

                hs_age = (now_i - hs) if hs > 0 else -1
                boot_t = self._node_boot_ts.setdefault(nid, now_f)

                if not enabled:
                    healthy = False
                elif not present:
                    healthy = False
                elif hs > 0 and hs_age <= max_hs_age:
                    healthy = True
                elif hs == 0 and (now_f - boot_t) < 75:
                    # Grace window right after startup while initial handshake forms; send a 1-packet ping nudge
                    self.docker.exec_in(cname, f"ping -I '{iface}' -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 || true", timeout=3)
                    healthy = True
                else:
                    # Probe through interface once before declaring dead (in case tunnel was merely idle)
                    ping_res = self.docker.exec_in(cname, f"ping -I '{iface}' -c 1 -W 2 1.1.1.1 >/dev/null 2>&1", timeout=4)
                    healthy = ping_res.returncode == 0

                if enabled:
                    new_health[nid] = healthy

                nodes_state.append(
                    {
                        "id": nid,
                        "tunnel_id": tid,
                        "name": n["name"],
                        "interface": iface,
                        "endpoint_ip": n["endpoint_ip"],
                        "endpoint_port": n["endpoint_port"],
                        "weight": n["weight"],
                        "enabled": enabled,
                        "present": present,
                        "latest_handshake": hs,
                        "handshake_age_sec": hs_age,
                        "healthy": healthy,
                        "rx_bytes": rx_b,
                        "tx_bytes": tx_b,
                    }
                )

        self.metrics.record_snapshot(
            peers=peers,
            nodes_state=nodes_state,
            handshake_max_age=max_hs_age,
            retention_days=int(sys_cfg.get("metrics_retention_days") or 30),
        )

        if check_integrity:
            self.engine.reconcile_dynamic_policies(new_health=new_health)
