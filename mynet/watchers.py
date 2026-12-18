"""Background watchers for periodic ipset updates and Docker Amnezia lifecycle events."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import json
import logging
import subprocess
import threading
import time
from typing import Any

from mynet.apply_engine import ApplyEngine, ApplyResult
from mynet.cascade import resolve_effective_states
from mynet.constants import AMNEZIA_CONTAINER_PREFIX, DEFAULT_IPSET_MODE, MyNetError
from mynet.dns_manager import DnsManager
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig
from mynet.ipset_manager import IPSetManager, IPSetRuntimeStatus
from mynet.net_rules import TrafficCounter
from mynet.store import SettingsStore

__all__ = [
    "DOCKER_EVENTS_COMMAND",
    "DockerEventsWatcher",
    "IPSetUpdater",
    "is_amnezia_start_event",
    "parse_docker_event_line",
]

logger = logging.getLogger(__name__)

DOCKER_EVENTS_COMMAND: tuple[str, ...] = (
    "docker",
    "events",
    "--filter",
    "type=container",
    "--filter",
    "event=start",
    "--format",
    "{{json .}}",
)


def _has_non_empty_urls(ipset_cfg: Mapping[str, Any]) -> bool:
    raw_urls = ipset_cfg.get("urls")
    if not isinstance(raw_urls, Sequence) or isinstance(raw_urls, (str, bytes, bytearray)):
        return False
    return any(isinstance(url, str) and url.strip() for url in raw_urls)


def _default_process_factory(cmd: Sequence[str]) -> subprocess.Popen[str]:
    """Start a line-buffered text subprocess for streaming Docker events."""
    return subprocess.Popen(
        [str(part) for part in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )


def parse_docker_event_line(raw_line: str) -> dict[str, Any] | None:
    """Safely parse a single JSON line from `docker events --format '{{json .}}'`."""
    if not isinstance(raw_line, str):
        return None
    cleaned = raw_line.strip()
    if not cleaned:
        return None
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def is_amnezia_start_event(event: Mapping[str, Any]) -> str | None:
    """Return cleaned Amnezia container name if ``event`` is a container start for ``amnezia-awg*``."""
    if not isinstance(event, Mapping):
        return None

    event_type = event.get("Type")
    if event_type is None:
        event_type = event.get("type")
    if not isinstance(event_type, str) or event_type.strip().lower() != "container":
        return None

    action = event.get("Action")
    if action is None:
        action = event.get("status")
    if not isinstance(action, str) or action.strip().lower() != "start":
        return None

    actor = event.get("Actor")
    if not isinstance(actor, Mapping):
        return None
    attributes = actor.get("Attributes")
    if not isinstance(attributes, Mapping):
        return None

    raw_name = attributes.get("name")
    if not isinstance(raw_name, str):
        return None

    cleaned_name = raw_name.strip().lstrip("/").strip()
    if not cleaned_name:
        return None
    if cleaned_name.startswith(AMNEZIA_CONTAINER_PREFIX):
        return cleaned_name
    return None


class IPSetUpdater:
    """Periodic background updater for URL-backed ipsets using atomic kernel swap."""

    def __init__(
        self,
        store: SettingsStore,
        ipset_manager: IPSetManager,
        docker: AmneziaDockerClient,
        *,
        domain_group_manager: DomainGroupManager | None = None,
        dns_manager: DnsManager | None = None,
        env: EnvConfig | None = None,
        interval_seconds: float | None = None,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> None:
        resolved_env = env if env is not None else EnvConfig()
        raw_interval = (
            interval_seconds
            if interval_seconds is not None
            else float(resolved_env.ipset_update_interval)
        )
        if isinstance(raw_interval, bool) or not isinstance(raw_interval, (int, float)) or raw_interval <= 0:
            raise ValueError(f"interval_seconds must be a positive number, got {raw_interval!r}")

        self._store: SettingsStore = store
        self._ipset_manager: IPSetManager = ipset_manager
        self._docker: AmneziaDockerClient = docker
        self._domain_group_manager: DomainGroupManager | None = domain_group_manager
        self._dns_manager: DnsManager | None = dns_manager
        self._env: EnvConfig = resolved_env
        self._interval_seconds: float = float(raw_interval)
        self._on_error: Callable[[str, Exception], None] | None = on_error

        self._state_lock: threading.Lock = threading.Lock()
        self._cond: threading.Condition = threading.Condition(self._state_lock)
        self._stop_requested: bool = False
        self._trigger_requested: bool = False
        self._thread: threading.Thread | None = None
        self._last_run_at: float | None = None

    @property
    def is_running(self) -> bool:
        """Whether the background updater thread is currently alive."""
        with self._state_lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def last_run_at(self) -> float | None:
        """Unix timestamp (seconds) of the last completed ``run_once()`` execution, if any."""
        with self._state_lock:
            return self._last_run_at

    def _resolve_target_container(
        self,
        snapshot: Mapping[str, Any],
        container_name: str | None = None,
    ) -> str:
        if isinstance(container_name, str) and container_name.strip():
            return container_name.strip()
        amnezia = snapshot.get("amnezia")
        if isinstance(amnezia, Mapping):
            configured = amnezia.get("container_name")
            if isinstance(configured, str) and configured.strip():
                return configured.strip()
        return self._docker.find_amnezia_container()

    def run_once(
        self,
        *,
        container_name: str | None = None,
    ) -> dict[str, IPSetRuntimeStatus]:
        """Refresh URL-backed static ipsets and domain groups without holding ``store.lock`` during HTTP fetches."""
        snapshot = self._store.get_snapshot()
        cascade = resolve_effective_states(snapshot)
        raw_ipsets = snapshot.get("ipsets") or ()
        url_ipsets = [
            item
            for item in raw_ipsets
            if isinstance(item, Mapping)
            and str(item.get("mode") or DEFAULT_IPSET_MODE).strip().lower() != "dynamic"
            and _has_non_empty_urls(item)
            and (
                (sid := str(item.get("id") or "").strip()) not in cascade.ipsets
                or cascade.ipsets[sid].effective_enabled
            )
        ]

        raw_domain_groups = snapshot.get("domain_groups") or ()
        active_domain_groups = [
            item
            for item in raw_domain_groups
            if isinstance(item, Mapping)
            and (
                (gid := str(item.get("id") or "").strip()) not in cascade.domain_groups
                or cascade.domain_groups[gid].effective_enabled
            )
        ]
        url_domain_groups = (
            [item for item in active_domain_groups if _has_non_empty_urls(item)]
            if self._domain_group_manager is not None
            else []
        )

        if not url_ipsets and not url_domain_groups:
            with self._state_lock:
                self._last_run_at = time.time()
            return {}

        target_container: str | None = None
        results: dict[str, IPSetRuntimeStatus] = {}

        if url_ipsets:
            target_container = self._resolve_target_container(
                snapshot,
                container_name=container_name,
            )
            for ipset_cfg in url_ipsets:
                raw_id = ipset_cfg.get("id")
                ipset_id = str(raw_id).strip() if isinstance(raw_id, str) else ""
                try:
                    status = self._ipset_manager.sync_ipset(
                        target_container,
                        ipset_cfg,
                        fetch_urls=True,
                        ensure_binary=True,
                    )
                    results[status.ipset_id] = status
                except Exception as exc:
                    logger.warning(
                        "Ошибка фонового обновления ipset '%s': %s",
                        ipset_id or "<unknown>",
                        exc,
                    )
                    if self._on_error is not None:
                        try:
                            self._on_error(ipset_id, exc)
                        except Exception as cb_exc:
                            logger.warning(
                                "Ошибка в обработчике on_error для ipset '%s': %s",
                                ipset_id or "<unknown>",
                                cb_exc,
                            )

        updated_domain_groups = False
        if self._domain_group_manager is not None and url_domain_groups:
            for group_cfg in url_domain_groups:
                raw_gid = group_cfg.get("id")
                group_id = str(raw_gid).strip() if isinstance(raw_gid, str) else ""
                try:
                    self._domain_group_manager.sync_group(
                        group_cfg,
                        fetch_urls=True,
                    )
                    updated_domain_groups = True
                except Exception as exc:
                    logger.warning(
                        "Ошибка фонового обновления доменной группы '%s': %s",
                        group_id or "<unknown>",
                        exc,
                    )
                    if self._on_error is not None:
                        try:
                            self._on_error(group_id, exc)
                        except Exception as cb_exc:
                            logger.warning(
                                "Ошибка в обработчике on_error для доменной группы '%s': %s",
                                group_id or "<unknown>",
                                cb_exc,
                            )

        dns_cfg = snapshot.get("dns")
        dns_enabled = isinstance(dns_cfg, Mapping) and dns_cfg.get("enabled") is True
        if (
            updated_domain_groups
            and self._domain_group_manager is not None
            and self._dns_manager is not None
            and dns_enabled
        ):
            try:
                if target_container is None:
                    target_container = self._resolve_target_container(
                        snapshot,
                        container_name=container_name,
                    )
                domains_map = self._domain_group_manager.get_all_domains_map(
                    active_domain_groups
                )
                self._dns_manager.apply_dns(target_container, snapshot, domains_map)
            except Exception as exc:
                logger.warning(
                    "Ошибка мягкого перезапуска dnsmasq после обновления доменных групп: %s",
                    exc,
                )
                if self._on_error is not None:
                    try:
                        self._on_error("dns", exc)
                    except Exception as cb_exc:
                        logger.warning(
                            "Ошибка в обработчике on_error для dns: %s",
                            cb_exc,
                        )

        with self._state_lock:
            self._last_run_at = time.time()
        return results

    def start(self) -> None:
        """Start the daemon updater thread idempotently."""
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_requested = False
            self._trigger_requested = False
            thread = threading.Thread(
                target=self._run_loop,
                name="mynet-ipset-updater",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def trigger_now(self) -> None:
        """Wake up the background loop immediately for an out-of-schedule refresh."""
        with self._cond:
            self._trigger_requested = True
            self._cond.notify_all()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the background thread to stop and wait for clean termination."""
        with self._cond:
            self._stop_requested = True
            self._cond.notify_all()
            thread = self._thread

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

        with self._cond:
            if thread is not None and not thread.is_alive() and self._thread is thread:
                self._thread = None

    def _run_loop(self) -> None:
        while True:
            with self._cond:
                if not self._stop_requested and not self._trigger_requested:
                    self._cond.wait(timeout=self._interval_seconds)
                if self._stop_requested:
                    break
                self._trigger_requested = False

            try:
                self.run_once()
            except Exception as exc:
                logger.warning("Ошибка цикла фонового обновления ipset: %s", exc)


class DockerEventsWatcher:
    """Watches host ``docker events`` and automatically recovers MyNet on Amnezia start/restart."""

    def __init__(
        self,
        store: SettingsStore,
        docker: AmneziaDockerClient,
        apply_engine: ApplyEngine,
        *,
        self_container: str = "mynet",
        get_tunnel_online_map: Callable[[], Mapping[str, bool]] | None = None,
        on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = None,
        on_amnezia_recovered: Callable[[str], None] | None = None,
        debounce_seconds: float = 1.5,
        reconnect_backoff_base: float = 1.0,
        reconnect_backoff_max: float = 30.0,
        interface_ready_timeout: float = 45.0,
        interface_ready_poll_interval: float = 2.0,
        process_factory: Callable[[Sequence[str]], Any] | None = None,
    ) -> None:
        if isinstance(debounce_seconds, bool) or not isinstance(debounce_seconds, (int, float)) or debounce_seconds < 0:
            raise ValueError(f"debounce_seconds must be >= 0, got {debounce_seconds!r}")
        if (
            isinstance(reconnect_backoff_base, bool)
            or not isinstance(reconnect_backoff_base, (int, float))
            or reconnect_backoff_base <= 0
        ):
            raise ValueError(
                f"reconnect_backoff_base must be > 0, got {reconnect_backoff_base!r}"
            )
        if (
            isinstance(reconnect_backoff_max, bool)
            or not isinstance(reconnect_backoff_max, (int, float))
            or reconnect_backoff_max < reconnect_backoff_base
        ):
            raise ValueError(
                f"reconnect_backoff_max ({reconnect_backoff_max!r}) must be >= "
                f"reconnect_backoff_base ({reconnect_backoff_base!r})"
            )
        if (
            isinstance(interface_ready_timeout, bool)
            or not isinstance(interface_ready_timeout, (int, float))
            or interface_ready_timeout < 0
        ):
            raise ValueError(
                f"interface_ready_timeout must be >= 0, got {interface_ready_timeout!r}"
            )
        if (
            isinstance(interface_ready_poll_interval, bool)
            or not isinstance(interface_ready_poll_interval, (int, float))
            or interface_ready_poll_interval <= 0
        ):
            raise ValueError(
                f"interface_ready_poll_interval must be > 0, got {interface_ready_poll_interval!r}"
            )

        self._store: SettingsStore = store
        self._docker: AmneziaDockerClient = docker
        self._apply_engine: ApplyEngine = apply_engine
        self._self_container: str = self_container
        self._get_tunnel_online_map: Callable[[], Mapping[str, bool]] | None = get_tunnel_online_map
        self._on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = (
            on_before_iptables_flush
        )
        self._on_amnezia_recovered: Callable[[str], None] | None = on_amnezia_recovered
        self._debounce_seconds: float = float(debounce_seconds)
        self._reconnect_backoff_base: float = float(reconnect_backoff_base)
        self._reconnect_backoff_max: float = float(reconnect_backoff_max)
        self._interface_ready_timeout: float = float(interface_ready_timeout)
        self._interface_ready_poll_interval: float = float(interface_ready_poll_interval)
        self._process_factory: Callable[[Sequence[str]], Any] = (
            process_factory if process_factory is not None else _default_process_factory
        )

        self._state_lock: threading.Lock = threading.Lock()
        self._stop_event: threading.Event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_process: Any | None = None
        self._recovery_count: int = 0

    @property
    def is_running(self) -> bool:
        """Whether the Docker events watcher thread is currently alive."""
        with self._state_lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def recovery_count(self) -> int:
        """Number of completed Amnezia recovery cycles."""
        with self._state_lock:
            return self._recovery_count

    def recover_amnezia(self, container_name: str | None = None) -> ApplyResult:
        """Run the full serialized Amnezia recovery pipeline under ``apply_engine.lock``."""
        target_container = (
            container_name.strip()
            if isinstance(container_name, str) and container_name.strip()
            else self._docker.find_amnezia_container()
        )

        if self._interface_ready_timeout > 0:
            wait_fn = getattr(self._docker, "wait_for_amnezia_interface", None)
            if callable(wait_fn):
                ready = wait_fn(
                    target_container,
                    timeout=self._interface_ready_timeout,
                    poll_interval=self._interface_ready_poll_interval,
                    stop_event=self._stop_event,
                )
                if ready is None:
                    if not self._stop_event.is_set():
                        logger.warning(
                            "Локальный интерфейс Amnezia в контейнере '%s' не появился за %.1f с; "
                            "восстановление продолжится, а при появлении интерфейса сработает фоновая синхронизация HealthMonitor",
                            target_container,
                            self._interface_ready_timeout,
                        )
                elif isinstance(ready, tuple) and len(ready) == 3:
                    live_iface, live_gw, live_subnet = ready
                    logger.info(
                        "Интерфейс Amnezia '%s' в контейнере '%s' готов (gateway=%s, subnet=%s)",
                        live_iface,
                        target_container,
                        live_gw,
                        live_subnet,
                    )

        with self._apply_engine.lock:
            try:
                self._docker.ensure_shared_network(target_container, self._self_container)
            except MyNetError as exc:
                if exc.code == "DOCKER_NETWORK_CONNECT_FAILED":
                    logger.warning(
                        "Не удалось подключить контейнер '%s' к сети '%s': %s",
                        self._self_container,
                        target_container,
                        exc.message,
                    )
                else:
                    raise

            self._docker.ensure_ipset_installed(target_container)

            existing_clients = self._store.list_clients()
            amnezia_params, merged_clients = self._docker.sync_with_amnezia(
                existing_clients,
                container_name=target_container,
            )
            self._store.update_amnezia_and_clients(amnezia_params, merged_clients)

            if self._on_amnezia_recovered is not None:
                try:
                    self._on_amnezia_recovered(target_container)
                except Exception as exc:
                    logger.warning(
                        "Ошибка в обработчике on_amnezia_recovered для '%s': %s",
                        target_container,
                        exc,
                    )

            online_map: dict[str, bool] | None = None
            if self._get_tunnel_online_map is not None:
                raw_online_map = self._get_tunnel_online_map()
                if raw_online_map is not None:
                    online_map = dict(raw_online_map)

            result = self._apply_engine.apply(
                tunnel_online_map=online_map,
                on_before_iptables_flush=self._on_before_iptables_flush,
                container_name=target_container,
            )
            with self._state_lock:
                self._recovery_count += 1
            return result

    def start(self) -> None:
        """Start the daemon Docker events watcher thread idempotently."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run_loop,
                name="mynet-docker-events",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the watcher thread and cleanly terminate any active ``docker events`` process."""
        self._stop_event.set()
        with self._state_lock:
            proc = self._active_process
            thread = self._thread

        if proc is not None:
            self._terminate_process(proc)

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

        with self._state_lock:
            if self._active_process is proc:
                self._active_process = None
            if thread is not None and not thread.is_alive() and self._thread is thread:
                self._thread = None

    @staticmethod
    def _wait_process(proc: Any, timeout: float) -> bool:
        wait_fn = getattr(proc, "wait", None)
        if not callable(wait_fn):
            return True
        try:
            wait_fn(timeout=timeout)
            return True
        except subprocess.TimeoutExpired:
            return False
        except TypeError:
            try:
                wait_fn()
                return True
            except Exception:
                return False
        except OSError:
            return True

    @classmethod
    def _terminate_process(cls, proc: Any) -> None:
        if proc is None:
            return

        poll_fn = getattr(proc, "poll", None)
        is_alive = True
        if callable(poll_fn):
            try:
                is_alive = poll_fn() is None
            except Exception:
                is_alive = True

        if is_alive:
            terminate_fn = getattr(proc, "terminate", None)
            if callable(terminate_fn):
                try:
                    terminate_fn()
                except OSError:
                    pass

            if not cls._wait_process(proc, timeout=1.0):
                kill_fn = getattr(proc, "kill", None)
                if callable(kill_fn):
                    try:
                        kill_fn()
                    except OSError:
                        pass
                cls._wait_process(proc, timeout=1.0)
        else:
            cls._wait_process(proc, timeout=0.5)

        for stream_name in ("stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            close_fn = getattr(stream, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

    def _run_loop(self) -> None:
        backoff = self._reconnect_backoff_base
        last_recovered_container: str | None = None
        last_recovery_monotonic: float | None = None

        while not self._stop_event.is_set():
            try:
                proc = self._process_factory(DOCKER_EVENTS_COMMAND)
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                logger.warning(
                    "Не удалось запустить docker events (%s); переподключение через %.2f с",
                    exc,
                    backoff,
                )
                if self._stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._reconnect_backoff_max)
                continue

            with self._state_lock:
                if self._stop_event.is_set():
                    should_abort = True
                else:
                    self._active_process = proc
                    should_abort = False

            if should_abort:
                self._terminate_process(proc)
                break

            try:
                stdout = getattr(proc, "stdout", None)
                if stdout is not None:
                    while not self._stop_event.is_set():
                        try:
                            raw_line = stdout.readline()
                        except (OSError, ValueError):
                            break
                        if not raw_line:
                            break
                        if isinstance(raw_line, bytes):
                            raw_line = raw_line.decode("utf-8", errors="replace")

                        event = parse_docker_event_line(raw_line)
                        if event is None:
                            continue

                        container_name = is_amnezia_start_event(event)
                        if container_name is None:
                            continue

                        now = time.monotonic()
                        if (
                            self._debounce_seconds > 0
                            and last_recovered_container == container_name
                            and last_recovery_monotonic is not None
                            and (now - last_recovery_monotonic) < self._debounce_seconds
                        ):
                            logger.debug(
                                "Пропуск дублирующегося события старта '%s' (debounce)",
                                container_name,
                            )
                            continue

                        if self._debounce_seconds > 0:
                            if self._stop_event.wait(timeout=self._debounce_seconds):
                                break

                        if self._stop_event.is_set():
                            break

                        try:
                            self.recover_amnezia(container_name=container_name)
                        except Exception as exc:
                            logger.warning(
                                "Ошибка восстановления MyNet после старта '%s': %s",
                                container_name,
                                exc,
                            )
                        finally:
                            last_recovered_container = container_name
                            last_recovery_monotonic = time.monotonic()
                            backoff = self._reconnect_backoff_base
            finally:
                with self._state_lock:
                    if self._active_process is proc:
                        self._active_process = None
                self._terminate_process(proc)

            if self._stop_event.is_set():
                break

            logger.warning(
                "Поток docker events завершился; переподключение через %.2f с",
                backoff,
            )
            if self._stop_event.wait(timeout=backoff):
                break
            backoff = min(backoff * 2.0, self._reconnect_backoff_max)
