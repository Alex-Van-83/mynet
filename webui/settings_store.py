"""Thread-safe persistence, validation, migration, and cascade.env synchronization for settings.json."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import secrets
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from webui.auth import generate_random_password, hash_password
from webui.share_parser import parse_share_metadata, transform_awg_conf

VALID_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,20}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


def slugify_id(raw: str, prefix: str = "item") -> str:
    s = re.sub(r"[^a-z0-9_]+", "_", raw.strip().lower()).strip("_")
    if not s or not s[0].isalnum():
        s = f"{prefix}_{secrets.token_hex(3)}"
    # Keep <= 20 chars so ipset name "dg_<id>_tmp" never exceeds 31 chars (IPSET_MAXNAMELEN)
    return s[:20]


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    if not d or d.startswith("#"):
        return ""
    # Strip scheme, path, port, leading wildcard
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    if d.startswith("*."):
        d = d[2:]
    d = d.strip(".")
    if not d:
        return ""
    # Punycode IDN support
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Некорректное доменное имя: {raw}") from exc
    if not DOMAIN_RE.match(d):
        raise ValueError(f"Некорректное доменное имя: {raw}")
    return d


def normalize_ipv4_cidr(raw: str) -> str:
    s = raw.strip()
    if not s or s.startswith("#"):
        return ""
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError as exc:
        raise ValueError(f"Некорректный IPv4 адрес или подсеть: {raw}") from exc
    if net.version != 4:
        raise ValueError(f"Поддерживаются только IPv4 префиксы (получено IPv6): {raw}")
    return str(net)


def default_client_restrictions() -> dict[str, Any]:
    return {
        "paused": False,
        "default_route": "inherit",  # inherit | direct | ru_only | tunnel:<id>
        "blocked_groups": [],
        "group_routes": {},  # group_id -> direct | block | tunnel:<id>
        "rate_limit": {
            "download_mbps": 0.0,
            "upload_mbps": 0.0,
        },
        "quota": {
            "limit_gb": 0.0,
            "period": "monthly",  # daily | monthly | total
            "action": "block",
            "offset_bytes": 0,
        },
        "schedule": {
            "enabled": False,
            "days": list(VALID_DAYS),
            "start": "00:00",
            "end": "23:59",
        },
    }


def default_settings() -> dict[str, Any]:
    return {
        "version": 1,
        "system": {
            "container_name": "auto",
            "awg0_if": "awg0",
            "client_subnet": "10.8.1.0/24",
            "ui_port": int(os.environ.get("UI_PORT") or 8080),
            "timezone": os.environ.get("TZ") or "Europe/Moscow",
            "auto_reapply_watcher": True,
            "health_check_interval_sec": 20,
            "handshake_max_age_sec": 180,
            "dns_intercept": True,
            "dns_upstreams": ["1.1.1.1", "8.8.8.8"],
            "ru_zone_url": "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone",
            "ru_zone_fallback_url": "https://raw.githubusercontent.com/bivlked/amneziawg-installer/v5.25.0/cascade/ru.zone",
            "youtube_zone_url": "",
            "metrics_retention_days": 30,
        },
        "auth": {
            "username": "admin",
            "password_hash": "",
            "salt": "",
            "iterations": 200_000,
        },
        "tunnels": [],
        "domain_groups": [
            {
                "id": "youtube",
                "name": "YouTube и Google Video",
                "enabled": True,
                "priority": 10,
                "action": "none",
                "domains": [
                    "youtube.com",
                    "googlevideo.com",
                    "ytimg.com",
                    "youtu.be",
                    "ggpht.com",
                    "youtubei.googleapis.com",
                ],
                "cidrs": [],
                "zone_file": "data/youtube.zone.fallback",
                "zone_url": "",
            }
        ],
        "clients": {},
    }


def _parse_env_file(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip().strip("'").strip('"')
        result[k] = v
    return result


class SettingsStore:
    """Manages configs/settings.json, upstream .conf files, zone files, and cascade.env sync."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.configs_dir = root_dir / "configs"
        self.upstreams_dir = self.configs_dir / "upstreams"
        self.data_dir = root_dir / "data"
        self.settings_path = self.configs_dir / "settings.json"
        self.cascade_env_path = root_dir / "cascade.env"
        self.initial_pw_path = root_dir / ".admin_initial_password"
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {}

    def ensure_initialized(self) -> str | None:
        """Initialize settings.json (migrating cascade.env if present). Returns newly generated password if any."""
        with self._lock:
            self.configs_dir.mkdir(parents=True, exist_ok=True)
            self.upstreams_dir.mkdir(parents=True, exist_ok=True)
            self.data_dir.mkdir(parents=True, exist_ok=True)

            generated_pw: str | None = None
            if self.settings_path.is_file():
                raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
                self._data = self.validate_and_normalize(raw)
            else:
                base = default_settings()
                self._migrate_from_legacy_env(base)
                self._data = self.validate_and_normalize(base)

            # Initialize password if empty or if UI_PASSWORD env explicitly provided on first boot
            env_pw = os.environ.get("UI_PASSWORD", "").strip()
            auth = self._data["auth"]
            if not auth.get("password_hash"):
                pw = env_pw or generate_random_password(16)
                hashed = hash_password(pw)
                auth.update(hashed)
                generated_pw = pw
                if not env_pw:
                    self._write_secret_file(self.initial_pw_path, pw + "\n")

            self._save_locked(make_backup=False)
            return generated_pw

    def _migrate_from_legacy_env(self, target: dict[str, Any]) -> None:
        env = _parse_env_file(self.cascade_env_path)
        if env:
            sys_cfg = target["system"]
            if env.get("CONTAINER_NAME"):
                sys_cfg["container_name"] = env["CONTAINER_NAME"]
            if env.get("AWG0_IF"):
                sys_cfg["awg0_if"] = env["AWG0_IF"]
            if env.get("CLIENT_SUBNET"):
                try:
                    sys_cfg["client_subnet"] = normalize_ipv4_cidr(env["CLIENT_SUBNET"])
                except ValueError:
                    pass
            if env.get("RU_ZONE_URL"):
                sys_cfg["ru_zone_url"] = env["RU_ZONE_URL"]
            if env.get("RU_ZONE_FALLBACK_URL"):
                sys_cfg["ru_zone_fallback_url"] = env["RU_ZONE_FALLBACK_URL"]
            if env.get("YOUTUBE_ZONE_URL"):
                sys_cfg["youtube_zone_url"] = env["YOUTUBE_ZONE_URL"]
                target["domain_groups"][0]["zone_url"] = env["YOUTUBE_ZONE_URL"]

        # Import legacy configs/awg1.conf and configs/awg2.conf if present
        awg1 = self.configs_dir / "awg1.conf"
        if awg1.is_file():
            try:
                meta = parse_share_metadata(awg1.read_text(encoding="utf-8"))
                dest_rel = "configs/upstreams/s2_migrated.conf"
                self._write_secret_file(self.root_dir / dest_rel, meta["conf"])
                main_tun = next((t for t in target["tunnels"] if t["id"] == "main"), None)
                if main_tun is None:
                    main_tun = {
                        "id": "main",
                        "name": "Основной зарубежный туннель (S2)",
                        "enabled": True,
                        "mode": "weighted",
                        "is_default": True,
                        "nodes": [],
                    }
                    target["tunnels"].append(main_tun)
                main_tun["nodes"].append(
                    {
                        "id": "s2_migrated",
                        "name": f"Server2 ({meta['endpoint_ip']})",
                        "interface": "awg1",
                        "endpoint_ip": meta["endpoint_ip"],
                        "endpoint_port": meta["endpoint_port"],
                        "address": meta["address"],
                        "server_public_key": meta["server_public_key"],
                        "conf_path": dest_rel,
                        "weight": 100,
                        "enabled": True,
                    }
                )
            except Exception:  # noqa: BLE001
                pass

        awg2 = self.configs_dir / "awg2.conf"
        if awg2.is_file():
            try:
                meta = parse_share_metadata(awg2.read_text(encoding="utf-8"))
                dest_rel = "configs/upstreams/s3_migrated.conf"
                self._write_secret_file(self.root_dir / dest_rel, meta["conf"])
                yt_tun = next((t for t in target["tunnels"] if t["id"] == "youtube"), None)
                if yt_tun is None:
                    yt_tun = {
                        "id": "youtube",
                        "name": "Туннель YouTube (S3)",
                        "enabled": True,
                        "mode": "failover",
                        "is_default": False,
                        "nodes": [],
                    }
                    target["tunnels"].append(yt_tun)
                yt_tun["enabled"] = True
                yt_tun["nodes"].append(
                    {
                        "id": "s3_migrated",
                        "name": f"Server3 ({meta['endpoint_ip']})",
                        "interface": "awg2",
                        "endpoint_ip": meta["endpoint_ip"],
                        "endpoint_port": meta["endpoint_port"],
                        "address": meta["address"],
                        "server_public_key": meta["server_public_key"],
                        "conf_path": dest_rel,
                        "weight": 100,
                        "enabled": True,
                    }
                )
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _write_secret_file(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8", newline="\n")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def get_raw(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._data)

    def get_public_view(self) -> dict[str, Any]:
        """Return settings safe for sending to authenticated UI (masks auth password hash/salt)."""
        with self._lock:
            data = copy.deepcopy(self._data)
        auth = data.get("auth", {})
        data["auth"] = {
            "username": auth.get("username", "admin"),
            "has_password": bool(auth.get("password_hash")),
        }
        return data

    def validate_and_normalize(self, incoming: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(incoming, dict):
            raise ValueError("Корневой объект настроек должен быть JSON-словарем")

        base = default_settings()
        out: dict[str, Any] = {
            "version": 1,
            "system": copy.deepcopy(base["system"]),
            "auth": copy.deepcopy(self._data.get("auth") if self._data else base["auth"]),
            "tunnels": [],
            "domain_groups": [],
            "clients": {},
        }

        # Preserve auth if provided internally
        if isinstance(incoming.get("auth"), dict) and incoming["auth"].get("password_hash"):
            out["auth"] = {
                "username": str(incoming["auth"].get("username") or "admin").strip() or "admin",
                "password_hash": str(incoming["auth"]["password_hash"]),
                "salt": str(incoming["auth"]["salt"]),
                "iterations": int(incoming["auth"].get("iterations") or 200_000),
            }
        elif isinstance(incoming.get("auth"), dict) and incoming["auth"].get("username"):
            out["auth"]["username"] = str(incoming["auth"]["username"]).strip() or "admin"

        # 1. System
        sys_in = incoming.get("system") or {}
        if not isinstance(sys_in, dict):
            raise ValueError("Секция system должна быть объектом")
        sys_out = out["system"]
        cname = str(sys_in.get("container_name") or "auto").strip()
        if not re.match(r"^[A-Za-z0-9_.-]+$", cname):
            raise ValueError(f"Недопустимое имя контейнера: {cname}")
        sys_out["container_name"] = cname

        awg0 = str(sys_in.get("awg0_if") or "awg0").strip()
        if not re.match(r"^[a-zA-Z0-9_.-]{1,15}$", awg0):
            raise ValueError(f"Недопустимое имя интерфейса: {awg0}")
        sys_out["awg0_if"] = awg0

        sys_out["client_subnet"] = normalize_ipv4_cidr(str(sys_in.get("client_subnet") or "10.8.1.0/24"))

        ui_port = int(sys_in.get("ui_port") or 8080)
        if not (1 <= ui_port <= 65535):
            raise ValueError("ui_port должен быть в диапазоне 1..65535")
        sys_out["ui_port"] = ui_port

        sys_out["timezone"] = str(sys_in.get("timezone") or "Europe/Moscow").strip()
        sys_out["auto_reapply_watcher"] = bool(sys_in.get("auto_reapply_watcher", True))
        sys_out["health_check_interval_sec"] = max(5, min(600, int(sys_in.get("health_check_interval_sec") or 20)))
        sys_out["handshake_max_age_sec"] = max(30, min(3600, int(sys_in.get("handshake_max_age_sec") or 180)))
        sys_out["dns_intercept"] = bool(sys_in.get("dns_intercept", True))

        upstreams_raw = sys_in.get("dns_upstreams")
        if isinstance(upstreams_raw, list) and upstreams_raw:
            dns_list: list[str] = []
            for item in upstreams_raw:
                ip_s = str(item).strip()
                if not ip_s:
                    continue
                ip_obj = ipaddress.ip_address(ip_s)
                if ip_obj.version != 4:
                    raise ValueError(f"DNS upstream должен быть IPv4: {ip_s}")
                dns_list.append(ip_s)
            sys_out["dns_upstreams"] = dns_list or ["1.1.1.1", "8.8.8.8"]

        for url_key in ("ru_zone_url", "ru_zone_fallback_url", "youtube_zone_url"):
            val = str(sys_in.get(url_key, sys_out[url_key]) or "").strip()
            if val and not (val.startswith("http://") or val.startswith("https://")):
                raise ValueError(f"Поле {url_key} должно начинаться с http:// или https://")
            sys_out[url_key] = val

        sys_out["metrics_retention_days"] = max(1, min(365, int(sys_in.get("metrics_retention_days") or 30)))

        # 2. Tunnels & Nodes
        tunnels_in = incoming.get("tunnels")
        if not isinstance(tunnels_in, list):
            tunnels_in = base["tunnels"]

        seen_tunnel_ids: set[str] = set()
        used_interfaces: set[str] = {sys_out["awg0_if"]}
        seen_node_ids: set[str] = set()
        default_seen = False

        def alloc_interface(preferred: str | None) -> str:
            if preferred and re.match(r"^awg[1-9]\d?$", preferred) and preferred not in used_interfaces:
                used_interfaces.add(preferred)
                return preferred
            for idx in range(1, 100):
                cand = f"awg{idx}"
                if cand not in used_interfaces:
                    used_interfaces.add(cand)
                    return cand
            raise ValueError("Превышен лимит выходных интерфейсов (awg1..awg99)")

        for t_raw in tunnels_in:
            if not isinstance(t_raw, dict):
                continue
            tid = slugify_id(str(t_raw.get("id") or t_raw.get("name") or "tunnel"), prefix="tun")
            while tid in seen_tunnel_ids:
                tid = slugify_id(f"{tid}_{secrets.token_hex(2)}", prefix="tun")
            seen_tunnel_ids.add(tid)

            mode = str(t_raw.get("mode") or "weighted").lower()
            if mode not in ("weighted", "failover", "single"):
                mode = "weighted"

            is_def = bool(t_raw.get("is_default", False))
            if is_def and not default_seen:
                default_seen = True
            else:
                is_def = False

            nodes_out: list[dict[str, Any]] = []
            for n_raw in t_raw.get("nodes") or []:
                if not isinstance(n_raw, dict):
                    continue
                nid = slugify_id(str(n_raw.get("id") or n_raw.get("name") or "node"), prefix="srv")
                while nid in seen_node_ids:
                    nid = slugify_id(f"{nid}_{secrets.token_hex(2)}", prefix="srv")
                seen_node_ids.add(nid)

                iface = alloc_interface(str(n_raw.get("interface") or "").strip())
                ep_ip = str(n_raw.get("endpoint_ip") or "").strip()
                if not ep_ip:
                    raise ValueError(f"У сервера {nid} не указан endpoint_ip")
                ep_port = int(n_raw.get("endpoint_port") or 51820)
                weight = max(1, min(1000, int(n_raw.get("weight") or 100)))
                conf_path = str(n_raw.get("conf_path") or f"configs/upstreams/{nid}.conf").strip()
                # Prevent path traversal outside configs/
                rel_conf = Path(conf_path)
                if rel_conf.is_absolute() or ".." in rel_conf.parts:
                    raise ValueError(f"Небезопасный путь конфига: {conf_path}")

                nodes_out.append(
                    {
                        "id": nid,
                        "name": str(n_raw.get("name") or f"Server ({ep_ip})").strip(),
                        "interface": iface,
                        "endpoint_ip": ep_ip,
                        "endpoint_port": ep_port,
                        "address": str(n_raw.get("address") or "").strip(),
                        "server_public_key": str(n_raw.get("server_public_key") or "").strip(),
                        "conf_path": str(rel_conf),
                        "weight": weight,
                        "enabled": bool(n_raw.get("enabled", True)),
                    }
                )

            out["tunnels"].append(
                {
                    "id": tid,
                    "name": str(t_raw.get("name") or tid).strip(),
                    "enabled": bool(t_raw.get("enabled", True)),
                    "mode": mode,
                    "is_default": is_def,
                    "nodes": nodes_out,
                }
            )

        if not default_seen and out["tunnels"]:
            out["tunnels"][0]["is_default"] = True

        valid_route_targets = {"direct", "block", "none"} | {f"tunnel:{t['id']}" for t in out["tunnels"]}

        # 3. Domain Groups
        seen_group_ids: set[str] = set()
        groups_in = incoming.get("domain_groups")
        if groups_in is None:
            groups_in = base["domain_groups"]
        for idx, g_raw in enumerate(groups_in):
            if not isinstance(g_raw, dict):
                continue
            gid = slugify_id(str(g_raw.get("id") or g_raw.get("name") or f"grp_{idx}"), prefix="grp")
            if gid == "ru":
                gid = "ru_custom"
            while gid in seen_group_ids:
                gid = slugify_id(f"{gid}_{secrets.token_hex(2)}", prefix="grp")
            seen_group_ids.add(gid)

            action = str(g_raw.get("action") or "none").strip()
            if action not in valid_route_targets:
                # Fallback if referenced tunnel was removed
                action = "none"

            domains_raw = g_raw.get("domains") or []
            if isinstance(domains_raw, str):
                domains_raw = [x for x in re.split(r"[\s,;]+", domains_raw) if x]
            domains_clean: list[str] = []
            seen_dom: set[str] = set()
            for d in domains_raw:
                nd = normalize_domain(str(d))
                if nd and nd not in seen_dom:
                    seen_dom.add(nd)
                    domains_clean.append(nd)

            cidrs_raw = g_raw.get("cidrs") or []
            if isinstance(cidrs_raw, str):
                cidrs_raw = [x for x in re.split(r"[\s,;]+", cidrs_raw) if x]
            cidrs_clean: list[str] = []
            seen_cidr: set[str] = set()
            for c in cidrs_raw:
                nc = normalize_ipv4_cidr(str(c))
                if nc and nc not in seen_cidr:
                    seen_cidr.add(nc)
                    cidrs_clean.append(nc)

            zone_file = str(g_raw.get("zone_file") or "").strip()
            if zone_file:
                zf_path = Path(zone_file)
                if zf_path.is_absolute() or ".." in zf_path.parts:
                    raise ValueError(f"Небезопасный путь zone_file: {zone_file}")
                zone_file = str(zf_path)

            zone_url = str(g_raw.get("zone_url") or "").strip()
            if zone_url and not (zone_url.startswith("http://") or zone_url.startswith("https://")):
                raise ValueError(f"zone_url в группе {gid} должен начинаться с http(s)://")

            out["domain_groups"].append(
                {
                    "id": gid,
                    "name": str(g_raw.get("name") or gid).strip(),
                    "enabled": bool(g_raw.get("enabled", True)),
                    "priority": max(1, min(9999, int(g_raw.get("priority") or (idx + 1) * 10))),
                    "action": action,
                    "domains": domains_clean,
                    "cidrs": cidrs_clean,
                    "zone_file": zone_file,
                    "zone_url": zone_url,
                }
            )

        out["domain_groups"].sort(key=lambda g: g["priority"])

        # 4. Clients
        clients_in = incoming.get("clients") or {}
        if isinstance(clients_in, list):
            clients_in = {c.get("public_key", f"client_{i}"): c for i, c in enumerate(clients_in) if isinstance(c, dict)}
        if not isinstance(clients_in, dict):
            raise ValueError("Секция clients должна быть объектом")

        valid_client_routes = {"inherit", "direct", "ru_only"} | {f"tunnel:{t['id']}" for t in out["tunnels"]}

        for pub_key, c_raw in clients_in.items():
            if not isinstance(c_raw, dict):
                continue
            pk = str(c_raw.get("public_key") or pub_key).strip()
            if not pk:
                continue
            ip_val = str(c_raw.get("ip") or "").strip()
            if ip_val:
                ip_val = ip_val.split("/", 1)[0].strip()
                ip_obj = ipaddress.ip_address(ip_val)
                if ip_obj.version != 4:
                    raise ValueError(f"IP клиента {pk} должен быть IPv4")

            r_in = c_raw.get("restrictions") or {}
            r_out = default_client_restrictions()
            r_out["paused"] = bool(r_in.get("paused", False))

            def_route = str(r_in.get("default_route") or "inherit").strip()
            r_out["default_route"] = def_route if def_route in valid_client_routes else "inherit"

            blocked = [str(g) for g in (r_in.get("blocked_groups") or []) if str(g) in seen_group_ids]
            r_out["blocked_groups"] = sorted(set(blocked))

            gr_in = r_in.get("group_routes") or {}
            gr_out: dict[str, str] = {}
            if isinstance(gr_in, dict):
                for gid, act in gr_in.items():
                    if gid in seen_group_ids and act in valid_route_targets and act != "none":
                        gr_out[gid] = str(act)
            r_out["group_routes"] = gr_out

            rl_in = r_in.get("rate_limit") or {}
            r_out["rate_limit"] = {
                "download_mbps": max(0.0, round(float(rl_in.get("download_mbps") or 0.0), 2)),
                "upload_mbps": max(0.0, round(float(rl_in.get("upload_mbps") or 0.0), 2)),
            }

            q_in = r_in.get("quota") or {}
            q_period = str(q_in.get("period") or "monthly").lower()
            if q_period not in ("daily", "monthly", "total"):
                q_period = "monthly"
            r_out["quota"] = {
                "limit_gb": max(0.0, round(float(q_in.get("limit_gb") or 0.0), 3)),
                "period": q_period,
                "action": "block",
                "offset_bytes": int(q_in.get("offset_bytes") or 0),
            }

            sch_in = r_in.get("schedule") or {}
            days = [d for d in (sch_in.get("days") or VALID_DAYS) if d in VALID_DAYS]
            start_t = str(sch_in.get("start") or "00:00").strip()
            end_t = str(sch_in.get("end") or "23:59").strip()
            if not TIME_RE.match(start_t):
                start_t = "00:00"
            if not TIME_RE.match(end_t):
                end_t = "23:59"
            r_out["schedule"] = {
                "enabled": bool(sch_in.get("enabled", False)),
                "days": days or list(VALID_DAYS),
                "start": start_t,
                "end": end_t,
            }

            amnezia_name = str(c_raw.get("amnezia_name") or "").strip()
            custom_name = str(c_raw.get("name") or amnezia_name or f"Клиент {ip_val or pk[:8]}").strip()

            out["clients"][pk] = {
                "public_key": pk,
                "ip": ip_val,
                "name": custom_name,
                "amnezia_name": amnezia_name,
                "note": str(c_raw.get("note") or "").strip(),
                "created_at": int(c_raw.get("created_at") or int(time.time())),
                "restrictions": r_out,
            }

        return out

    def save(self, updated: dict[str, Any]) -> dict[str, Any]:
        """Validate, persist settings.json with backup, and sync cascade.env."""
        with self._lock:
            normalized = self.validate_and_normalize(updated)
            self._data = normalized
            self._save_locked(make_backup=True)
            return self.get_public_view()

    def _save_locked(self, make_backup: bool = True) -> None:
        if make_backup and self.settings_path.is_file():
            bak = self.configs_dir / "settings.json.bak"
            shutil.copy2(self.settings_path, bak)
            try:
                bak.chmod(0o600)
            except OSError:
                pass

        content = json.dumps(self._data, ensure_ascii=False, indent=2) + "\n"
        self._write_secret_file(self.settings_path, content)
        self._sync_legacy_files_locked()

    def _sync_legacy_files_locked(self) -> None:
        """Keep cascade.env (and configs/awg1.conf, awg2.conf) synchronized for CLI tools."""
        sys_cfg = self._data["system"]
        tunnels = self._data["tunnels"]

        default_tun = next((t for t in tunnels if t.get("is_default")), tunnels[0] if tunnels else None)
        yt_tun = next((t for t in tunnels if t["id"] == "youtube"), None)

        s2_ep = "CHANGE_ME"
        awg1_if = "awg1"
        if default_tun:
            enabled_nodes = [n for n in default_tun["nodes"] if n.get("enabled")]
            if enabled_nodes:
                first = enabled_nodes[0]
                s2_ep = first["endpoint_ip"]
                awg1_if = first["interface"]
                src_conf = self.root_dir / first["conf_path"]
                if src_conf.is_file() and src_conf.resolve() != (self.configs_dir / "awg1.conf").resolve():
                    self._write_secret_file(self.configs_dir / "awg1.conf", src_conf.read_text(encoding="utf-8"))

        s3_ep = ""
        awg2_if = "awg2"
        if yt_tun and yt_tun.get("enabled"):
            yt_nodes = [n for n in yt_tun["nodes"] if n.get("enabled")]
            if yt_nodes:
                first_yt = yt_nodes[0]
                s3_ep = first_yt["endpoint_ip"]
                awg2_if = first_yt["interface"]
                src_conf = self.root_dir / first_yt["conf_path"]
                if src_conf.is_file() and src_conf.resolve() != (self.configs_dir / "awg2.conf").resolve():
                    self._write_secret_file(self.configs_dir / "awg2.conf", src_conf.read_text(encoding="utf-8"))

        cname = sys_cfg["container_name"]
        env_lines = [
            "# Auto-generated by MyNet Web UI from configs/settings.json",
            f"CONTAINER_NAME={cname}",
            f"AWG0_IF={sys_cfg['awg0_if']}",
            f"AWG1_IF={awg1_if}",
            f"AWG2_IF={awg2_if}",
            f"CLIENT_SUBNET={sys_cfg['client_subnet']}",
            f"S2_ENDPOINT={s2_ep}",
            f"S3_ENDPOINT={s3_ep}",
            "TABLE_ID=101",
            "FWMARK=0x101",
            "RULE_PRIO=10100",
            "TABLE_ID_YT=102",
            "FWMARK_YT=0x102",
            "RULE_PRIO_YT=10090",
            f"RU_ZONE_URL={sys_cfg['ru_zone_url']}",
            f"RU_ZONE_FALLBACK_URL={sys_cfg['ru_zone_fallback_url']}",
            f"YOUTUBE_ZONE_URL={sys_cfg['youtube_zone_url']}",
            "CONTAINER_CASCADE_DIR=/opt/mynet-cascade",
            f"UI_PORT={sys_cfg['ui_port']}",
        ]
        self._write_secret_file(self.cascade_env_path, "\n".join(env_lines) + "\n")

    def update_credentials(self, username: str, new_password: str) -> None:
        if len(new_password) < 6:
            raise ValueError("Пароль должен содержать минимум 6 символов")
        uname = username.strip() or "admin"
        with self._lock:
            hashed = hash_password(new_password)
            self._data["auth"] = {
                "username": uname,
                **hashed,
            }
            self._save_locked(make_backup=True)
            if self.initial_pw_path.exists():
                try:
                    self.initial_pw_path.unlink()
                except OSError:
                    pass

    def import_node_into_tunnel(
        self,
        tunnel_id: str,
        raw_share: str,
        name: str | None = None,
        weight: int = 100,
        node_id: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Parse vpn:// / .vpn / .conf, save upstream .conf, and attach/update node in tunnel."""
        meta = parse_share_metadata(raw_share)
        with self._lock:
            data = copy.deepcopy(self._data)
            tun = next((t for t in data["tunnels"] if t["id"] == tunnel_id), None)
            if not tun:
                raise ValueError(f"Туннель '{tunnel_id}' не найден")

            existing = None
            if node_id:
                existing = next((n for n in tun["nodes"] if n["id"] == node_id), None)

            nid = existing["id"] if existing else slugify_id(name or meta["suggested_name"], prefix="srv")
            if not existing:
                all_ids = {n["id"] for t in data["tunnels"] for n in t["nodes"]}
                while nid in all_ids:
                    nid = slugify_id(f"{nid}_{secrets.token_hex(2)}", prefix="srv")

            conf_rel = f"configs/upstreams/{nid}.conf"
            self._write_secret_file(self.root_dir / conf_rel, meta["conf"])

            node_obj = {
                "id": nid,
                "name": (name or "").strip() or (existing["name"] if existing else meta["suggested_name"]),
                "interface": existing["interface"] if existing else "",
                "endpoint_ip": meta["endpoint_ip"],
                "endpoint_port": meta["endpoint_port"],
                "address": meta["address"],
                "server_public_key": meta["server_public_key"],
                "conf_path": conf_rel,
                "weight": max(1, min(1000, int(weight or 100))),
                "enabled": bool(enabled),
            }
            if existing:
                idx = tun["nodes"].index(existing)
                tun["nodes"][idx] = node_obj
            else:
                tun["nodes"].append(node_obj)
                tun["enabled"] = True

            normalized = self.validate_and_normalize(data)
            self._data = normalized
            self._save_locked(make_backup=True)
            saved_tun = next(t for t in normalized["tunnels"] if t["id"] == tunnel_id)
            return next(n for n in saved_tun["nodes"] if n["id"] == nid)

    def read_node_conf(self, node_id: str) -> str:
        with self._lock:
            for t in self._data["tunnels"]:
                for n in t["nodes"]:
                    if n["id"] == node_id:
                        p = self.root_dir / n["conf_path"]
                        if p.is_file():
                            return p.read_text(encoding="utf-8")
                        raise FileNotFoundError(f"Файл конфига {n['conf_path']} не найден")
        raise KeyError(f"Узел {node_id} не найден")

    def save_node_conf(self, node_id: str, raw_conf: str) -> dict[str, Any]:
        conf = transform_awg_conf(raw_conf)
        meta = parse_share_metadata(conf)
        with self._lock:
            data = copy.deepcopy(self._data)
            for t in data["tunnels"]:
                for n in t["nodes"]:
                    if n["id"] == node_id:
                        self._write_secret_file(self.root_dir / n["conf_path"], conf)
                        n["endpoint_ip"] = meta["endpoint_ip"]
                        n["endpoint_port"] = meta["endpoint_port"]
                        n["address"] = meta["address"]
                        n["server_public_key"] = meta["server_public_key"]
                        self._data = self.validate_and_normalize(data)
                        self._save_locked(make_backup=True)
                        return copy.deepcopy(n)
        raise KeyError(f"Узел {node_id} не найден")

    def delete_unused_upstream_confs(self) -> None:
        with self._lock:
            referenced = {(self.root_dir / n["conf_path"]).resolve() for t in self._data["tunnels"] for n in t["nodes"]}
            if self.upstreams_dir.is_dir():
                for f in self.upstreams_dir.glob("*.conf"):
                    if f.resolve() not in referenced:
                        try:
                            f.unlink()
                        except OSError:
                            pass

    def merge_discovered_clients(self, discovered: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
        """Merge peers discovered from Amnezia container into settings.json clients section.
        Returns (new_count, updated_clients_dict).
        """
        new_count = 0
        changed = False
        with self._lock:
            data = copy.deepcopy(self._data)
            clients = data["clients"]
            for peer in discovered:
                pk = str(peer.get("public_key") or "").strip()
                if not pk:
                    continue
                ip_val = str(peer.get("ip") or "").split("/", 1)[0].strip()
                amz_name = str(peer.get("amnezia_name") or "").strip()
                if pk not in clients:
                    new_count += 1
                    changed = True
                    clients[pk] = {
                        "public_key": pk,
                        "ip": ip_val,
                        "name": amz_name or f"Клиент {ip_val or pk[:8]}",
                        "amnezia_name": amz_name,
                        "note": "",
                        "created_at": int(time.time()),
                        "restrictions": default_client_restrictions(),
                    }
                else:
                    cur = clients[pk]
                    if ip_val and cur.get("ip") != ip_val:
                        cur["ip"] = ip_val
                        changed = True
                    if amz_name and cur.get("amnezia_name") != amz_name:
                        # Update default generated name too if user never customized it
                        if not cur.get("name") or cur["name"].startswith("Клиент "):
                            cur["name"] = amz_name
                        cur["amnezia_name"] = amz_name
                        changed = True

            if changed:
                self._data = self.validate_and_normalize(data)
                self._save_locked(make_backup=False)
            return new_count, copy.deepcopy(self._data["clients"])

    def update_system_detected(self, container_name: str | None = None, client_subnet: str | None = None) -> None:
        with self._lock:
            changed = False
            if client_subnet:
                norm = normalize_ipv4_cidr(client_subnet)
                if self._data["system"].get("client_subnet") != norm:
                    self._data["system"]["client_subnet"] = norm
                    changed = True
            if container_name and self._data["system"].get("container_name") not in ("auto", container_name):
                self._data["system"]["container_name"] = container_name
                changed = True
            if changed:
                self._save_locked(make_backup=False)

    def read_zone_file(self, zone_name: str) -> str:
        allowed = {
            "youtube.zone.fallback": self.data_dir / "youtube.zone.fallback",
            "ru.zone.fallback": self.data_dir / "ru.zone.fallback",
        }
        if zone_name not in allowed:
            raise ValueError(f"Неизвестный файл зоны: {zone_name}")
        p = allowed[zone_name]
        if not p.is_file():
            return ""
        return p.read_text(encoding="utf-8", errors="replace")

    def write_zone_file(self, zone_name: str, text: str) -> int:
        allowed = {
            "youtube.zone.fallback": self.data_dir / "youtube.zone.fallback",
            "ru.zone.fallback": self.data_dir / "ru.zone.fallback",
        }
        if zone_name not in allowed:
            raise ValueError(f"Неизвестный файл зоны: {zone_name}")
        cleaned_lines: list[str] = []
        count = 0
        for idx, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                cleaned_lines.append(line.rstrip())
                continue
            try:
                cidr = normalize_ipv4_cidr(s)
                cleaned_lines.append(cidr)
                count += 1
            except ValueError as exc:
                raise ValueError(f"Строка {idx}: {exc}") from exc
        out_text = "\n".join(cleaned_lines).rstrip() + "\n"
        p = allowed[zone_name]
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(out_text, encoding="utf-8", newline="\n")
        os.replace(tmp, p)
        return count
