"""Application orchestrator and lifecycle manager (`MyNetApp`) for MyNet."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass
import logging
from pathlib import Path
import signal
import threading
from typing import Any

from mynet.api import MyNetAPIService, MyNetHTTPServer, create_http_server
from mynet.apply_engine import ApplyEngine
from mynet.auth import AuthManager
from mynet.constants import (
    DEFAULT_AUTH_PATH,
    DEFAULT_DOMAIN_GROUPS_DIR,
    DEFAULT_HOST_SYS_NET_ROOT,
    DEFAULT_INITIAL_PASSWORD_PATH,
    DEFAULT_IPSETS_DIR,
    DEFAULT_METRICS_DB_PATH,
    DEFAULT_RUNTIME_STATE_PATH,
    DEFAULT_SETTINGS_PATH,
    DEFAULT_UI_SECRET_PATH,
    MyNetError,
)
from mynet.dns_manager import DnsManager
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig, load_env_config
from mynet.healthcheck import HealthMonitor
from mynet.ipset_manager import IPSetManager, UrlFetcher, default_url_fetcher
from mynet.metrics_db import MetricsDB
from mynet.net_rules import NetRulesExecutor
from mynet.store import SettingsStore
from mynet.traffic_log import TrafficLogCollector
from mynet.tunnels import TunnelManager
from mynet.watchers import DockerEventsWatcher, IPSetUpdater

__all__ = [
    "AppPaths",
    "MyNetApp",
]

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Filesystem layout for MyNet configs, runtime data, secrets, and Web-UI assets."""

    settings_path: Path = Path(DEFAULT_SETTINGS_PATH)
    ipsets_dir: Path = Path(DEFAULT_IPSETS_DIR)
    domain_groups_dir: Path = Path(DEFAULT_DOMAIN_GROUPS_DIR)
    runtime_state_path: Path = Path(DEFAULT_RUNTIME_STATE_PATH)
    metrics_db_path: Path = Path(DEFAULT_METRICS_DB_PATH)
    auth_path: Path = Path(DEFAULT_AUTH_PATH)
    ui_secret_path: Path = Path(DEFAULT_UI_SECRET_PATH)
    initial_password_path: Path = Path(DEFAULT_INITIAL_PASSWORD_PATH)
    static_dir: Path = Path("webui")

    @classmethod
    def from_base_dir(cls, base_dir: str | Path) -> AppPaths:
        """Build an ``AppPaths`` instance rooted at ``base_dir``."""
        root = Path(base_dir)
        return cls(
            settings_path=root / DEFAULT_SETTINGS_PATH,
            ipsets_dir=root / DEFAULT_IPSETS_DIR,
            domain_groups_dir=root / DEFAULT_DOMAIN_GROUPS_DIR,
            runtime_state_path=root / DEFAULT_RUNTIME_STATE_PATH,
            metrics_db_path=root / DEFAULT_METRICS_DB_PATH,
            auth_path=root / DEFAULT_AUTH_PATH,
            ui_secret_path=root / DEFAULT_UI_SECRET_PATH,
            initial_password_path=root / DEFAULT_INITIAL_PASSWORD_PATH,
            static_dir=root / "webui",
        )


class MyNetApp:
    """Top-level service orchestrator tying together storage, network engine, watchers, and HTTP API."""

    def __init__(
        self,
        *,
        env: EnvConfig | None = None,
        paths: AppPaths | None = None,
        host: str = "0.0.0.0",
        port: int | None = None,
        self_container: str = "mynet",
        docker: AmneziaDockerClient | None = None,
        ipset_fetcher: UrlFetcher | None = None,
        events_process_factory: Callable[[Sequence[str]], Any] | None = None,
        traffic_log_process_factory: Callable[..., Any] | None = None,
        proc_root: str | Path = "/proc",
        host_sys_net_root: str | Path = DEFAULT_HOST_SYS_NET_ROOT,
        enable_watchers: bool = True,
        enable_healthcheck: bool = True,
    ) -> None:
        self.env: EnvConfig = env if env is not None else load_env_config(strict=False)
        self.paths: AppPaths = paths if paths is not None else AppPaths()
        self.host: str = str(host)
        self.port: int = self.env.webui_port if port is None else int(port)
        self.self_container: str = str(self_container)
        self.enable_watchers: bool = bool(enable_watchers)
        self.enable_healthcheck: bool = bool(enable_healthcheck)

        # Core storage & network orchestration components sharing one SettingsStore.lock
        self.store: SettingsStore = SettingsStore(self.paths.settings_path)
        self.docker: AmneziaDockerClient = (
            docker if docker is not None else AmneziaDockerClient()
        )
        self.ipset_manager: IPSetManager = IPSetManager(
            self.docker,
            ipsets_dir=self.paths.ipsets_dir,
            env=self.env,
            fetcher=ipset_fetcher if ipset_fetcher is not None else default_url_fetcher,
            lock=self.store.lock,
        )
        self.domain_group_manager: DomainGroupManager = DomainGroupManager(
            groups_dir=self.paths.domain_groups_dir,
            env=self.env,
            fetcher=ipset_fetcher if ipset_fetcher is not None else default_url_fetcher,
            lock=self.store.lock,
        )
        self.dns_manager: DnsManager = DnsManager(self.docker)
        self.tunnel_manager: TunnelManager = TunnelManager(self.docker)
        self.rules_executor: NetRulesExecutor = NetRulesExecutor(self.docker)
        self.apply_engine: ApplyEngine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env,
            tunnel_manager=self.tunnel_manager,
            rules_executor=self.rules_executor,
            domain_group_manager=self.domain_group_manager,
            dns_manager=self.dns_manager,
            runtime_state_path=self.paths.runtime_state_path,
            lock=self.store.lock,
            self_container=self.self_container,
        )
        self.metrics_db: MetricsDB = MetricsDB(self.paths.metrics_db_path)
        self.auth_manager: AuthManager = AuthManager(
            auth_path=self.paths.auth_path,
            secret_path=self.paths.ui_secret_path,
            initial_password_path=self.paths.initial_password_path,
            session_ttl=self.env.session_ttl,
        )
        self.health_monitor: HealthMonitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,
            self.metrics_db,
            env=self.env,
            rules_executor=self.rules_executor,
            proc_root=proc_root,
            host_sys_net_root=host_sys_net_root,
        )
        self.ipset_updater: IPSetUpdater = IPSetUpdater(
            self.store,
            self.ipset_manager,
            self.docker,
            domain_group_manager=self.domain_group_manager,
            dns_manager=self.dns_manager,
            env=self.env,
        )
        self.traffic_log_collector: TrafficLogCollector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            get_runtime_maps=self._get_traffic_log_runtime_maps,
            process_factory=traffic_log_process_factory,
        )
        self.docker_watcher: DockerEventsWatcher = DockerEventsWatcher(
            self.store,
            self.docker,
            self.apply_engine,
            self_container=self.self_container,
            get_tunnel_online_map=self.health_monitor.get_tunnel_online_map,
            on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats,
            on_amnezia_recovered=self._handle_amnezia_recovered,
            process_factory=events_process_factory,
        )
        self.api_service: MyNetAPIService = MyNetAPIService(
            store=self.store,
            docker=self.docker,
            ipset_manager=self.ipset_manager,
            apply_engine=self.apply_engine,
            metrics_db=self.metrics_db,
            auth_manager=self.auth_manager,
            health_monitor=self.health_monitor,
            domain_group_manager=self.domain_group_manager,
            dns_manager=self.dns_manager,
            traffic_log_collector=self.traffic_log_collector,
            env=self.env,
            static_dir=self.paths.static_dir,
        )

        self._lifecycle_lock: threading.RLock = threading.RLock()
        self._stop_event: threading.Event = threading.Event()
        self._started: bool = False
        self._http_server: MyNetHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._server_address: tuple[str, int] | None = None
        self._last_bootstrap_result: dict[str, Any] | None = None

    def __enter__(self) -> MyNetApp:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def _get_traffic_log_runtime_maps(self) -> tuple[dict[str, int], dict[str, str]]:
        """Read current ``(direction_marks, interface_stats_map)`` safely from ``ApplyEngine``."""
        with self.apply_engine.lock:
            state = getattr(self.apply_engine, "_state", None)
            direction_marks: dict[str, int] = {}
            interface_stats_map: dict[str, str] = {}

            raw_state_marks = getattr(state, "direction_marks", None)
            if isinstance(raw_state_marks, Mapping):
                for key, val in raw_state_marks.items():
                    if isinstance(val, int) and not isinstance(val, bool) and str(key).strip():
                        direction_marks[str(key).strip()] = val

            raw_state_ifaces = getattr(state, "interface_stats_map", None)
            if isinstance(raw_state_ifaces, Mapping):
                for key, val in raw_state_ifaces.items():
                    key_str = str(key).strip()
                    val_str = str(val).strip()
                    if key_str and val_str:
                        interface_stats_map[key_str] = val_str

            if not direction_marks or not interface_stats_map:
                last_apply = self.apply_engine.get_last_apply_result()
                if isinstance(last_apply, Mapping):
                    raw_last_marks = last_apply.get("direction_marks")
                    if not direction_marks and isinstance(raw_last_marks, Mapping):
                        for key, val in raw_last_marks.items():
                            if (
                                isinstance(val, int)
                                and not isinstance(val, bool)
                                and str(key).strip()
                            ):
                                direction_marks[str(key).strip()] = val
                    raw_last_ifaces = last_apply.get("interface_stats_map")
                    if not interface_stats_map and isinstance(raw_last_ifaces, Mapping):
                        for key, val in raw_last_ifaces.items():
                            key_str = str(key).strip()
                            val_str = str(val).strip()
                            if key_str and val_str:
                                interface_stats_map[key_str] = val_str

            return direction_marks, interface_stats_map

    def _handle_amnezia_recovered(self, container_name: str) -> None:
        """Notify health monitor and traffic log collector after Amnezia recovery."""
        self.health_monitor.notify_tunnels_started()
        try:
            self.traffic_log_collector.notify_amnezia_restarted(container_name)
        except Exception as exc:
            logger.warning(
                "Ошибка уведомления TrafficLogCollector о перезапуске '%s': %s",
                container_name,
                exc,
            )

    @property
    def bound_port(self) -> int | None:
        """Actual TCP port the HTTP server is listening on, or ``None`` if stopped."""
        with self._lifecycle_lock:
            if self._server_address is not None:
                return self._server_address[1]
            if self._http_server is not None:
                return int(self._http_server.server_address[1])
            return None

    @property
    def server_address(self) -> tuple[str, int] | None:
        """Actual ``(host, port)`` tuple the HTTP server is bound to, or ``None`` if stopped."""
        with self._lifecycle_lock:
            return self._server_address

    @property
    def is_running(self) -> bool:
        """Whether the service is currently started."""
        with self._lifecycle_lock:
            return self._started

    @property
    def last_bootstrap_result(self) -> dict[str, Any] | None:
        """Deep copy of the most recent ``bootstrap()`` result dictionary, if any."""
        with self._lifecycle_lock:
            if self._last_bootstrap_result is None:
                return None
            return copy.deepcopy(self._last_bootstrap_result)

    def bootstrap(
        self,
        *,
        run_initial_sync: bool = True,
        run_initial_apply: bool = True,
    ) -> dict[str, Any]:
        """Initialize store/auth and perform resilient initial Amnezia sync and rule apply."""
        self.store.ensure_initialized()
        auth_info = self.auth_manager.ensure_initialized()

        result: dict[str, Any] = {
            "auth": auth_info,
            "synced": False,
            "applied": False,
            "container_name": None,
            "apply_result": None,
            "warning": None,
        }

        if run_initial_sync or run_initial_apply:
            target_container: str | None = None
            mynet_docker_ip: str | None = None

            try:
                if run_initial_sync:
                    with self.apply_engine.lock:
                        target_container = self.docker.find_amnezia_container()
                        try:
                            net_info = self.docker.ensure_shared_network(
                                target_container,
                                self.self_container,
                            )
                            raw_ip = net_info.get("mynet_docker_ip")
                            if isinstance(raw_ip, str) and raw_ip.strip():
                                mynet_docker_ip = raw_ip.strip()
                        except MyNetError as exc:
                            if exc.code == "DOCKER_NETWORK_CONNECT_FAILED":
                                logger.warning(
                                    "Не удалось подключить контейнер '%s' к сети '%s': %s",
                                    self.self_container,
                                    target_container,
                                    exc.message,
                                )
                            else:
                                raise

                        self.docker.ensure_ipset_installed(target_container)

                        existing_clients = self.store.list_clients()
                        amnezia_params, merged_clients = self.docker.sync_with_amnezia(
                            existing_clients,
                            container_name=target_container,
                        )
                        self.store.update_amnezia_and_clients(amnezia_params, merged_clients)
                        self.health_monitor.notify_tunnels_started()

                        result["synced"] = True
                        result["container_name"] = target_container

                if run_initial_apply:
                    with self.apply_engine.lock:
                        if not run_initial_sync:
                            self.health_monitor.notify_tunnels_started()
                        apply_res = self.apply_engine.apply(
                            tunnel_online_map=self.health_monitor.get_tunnel_online_map(),
                            mynet_docker_ip=mynet_docker_ip,
                            on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats,
                            container_name=target_container,
                        )
                        result["applied"] = True
                        result["container_name"] = apply_res.container_name
                        result["apply_result"] = apply_res.to_dict()
            except (MyNetError, OSError) as exc:
                warning_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                logger.warning(
                    "Первичная синхронизация/применение правил при запуске пропущены: %s. "
                    "Сервис продолжит работу; восстановление выполнится автоматически при появлении Amnezia.",
                    warning_msg,
                )
                result["warning"] = warning_msg

        with self._lifecycle_lock:
            self._last_bootstrap_result = copy.deepcopy(result)

        return result

    def start(
        self,
        *,
        run_initial_sync: bool = True,
        run_initial_apply: bool = True,
    ) -> None:
        """Bootstrap the service, start the HTTP server, and launch background threads idempotently."""
        with self._lifecycle_lock:
            if self._started:
                return

            self._stop_event.clear()
            self.bootstrap(
                run_initial_sync=run_initial_sync,
                run_initial_apply=run_initial_apply,
            )

            server = create_http_server(
                self.api_service,
                host=self.host,
                port=self.port,
            )
            bound_host = str(server.server_address[0])
            bound_port = int(server.server_address[1])
            http_thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="mynet-http-server",
                daemon=True,
            )

            self._http_server = server
            self._http_thread = http_thread
            self._server_address = (bound_host, bound_port)

            try:
                http_thread.start()
                if self.enable_healthcheck:
                    self.health_monitor.start()
                if self.enable_watchers:
                    self.ipset_updater.start()
                    self.docker_watcher.start()
                    self.traffic_log_collector.start()
            except Exception:
                self.stop()
                raise

            self._started = True
            logger.info(
                "MyNet запущен: HTTP=%s:%d, healthcheck=%s, watchers=%s",
                bound_host,
                bound_port,
                self.enable_healthcheck,
                self.enable_watchers,
            )

    def request_stop(self) -> None:
        """Signal ``serve_forever()`` to exit its wait loop."""
        self._stop_event.set()

    def stop(self, timeout: float = 5.0) -> None:
        """Idempotently stop all background workers, HTTP server, and close ``MetricsDB``."""
        self._stop_event.set()

        # 1. Stop Docker events watcher (and terminate `docker events` subprocess)
        try:
            self.docker_watcher.stop(timeout=timeout)
        except Exception:
            logger.exception("Ошибка при остановке DockerEventsWatcher")

        # 2. Stop periodic ipset updater
        try:
            self.ipset_updater.stop(timeout=timeout)
        except Exception:
            logger.exception("Ошибка при остановке IPSetUpdater")

        # 3. Stop health monitor
        try:
            self.health_monitor.stop(timeout=timeout)
        except Exception:
            logger.exception("Ошибка при остановке HealthMonitor")

        # 4. Stop Traffic Log collector (flushes remaining batch before MetricsDB closes)
        try:
            self.traffic_log_collector.stop(timeout=timeout)
        except Exception:
            logger.exception("Ошибка при остановке TrafficLogCollector")

        # 5. Shutdown HTTP server and join its thread
        with self._lifecycle_lock:
            http_server = self._http_server
            http_thread = self._http_thread
            self._http_server = None
            self._http_thread = None
            self._server_address = None
            self._started = False

        if http_server is not None:
            try:
                http_server.shutdown()
            except Exception:
                logger.exception("Ошибка при остановке MyNetHTTPServer.shutdown()")
            try:
                http_server.server_close()
            except Exception:
                logger.exception("Ошибка при закрытии сокета MyNetHTTPServer")

        if http_thread is not None and http_thread is not threading.current_thread():
            try:
                http_thread.join(timeout=timeout)
            except Exception:
                logger.exception("Ошибка при ожидании завершения потока MyNetHTTPServer")

        # 6. Close SQLite metrics connection
        try:
            self.metrics_db.close()
        except Exception:
            logger.exception("Ошибка при закрытии MetricsDB")

    def serve_forever(
        self,
        *,
        run_initial_sync: bool = True,
        run_initial_apply: bool = True,
        install_signals: bool = True,
    ) -> None:
        """Start the application and block until SIGINT/SIGTERM or ``request_stop()``."""
        can_install_signals = (
            install_signals and threading.current_thread() is threading.main_thread()
        )
        previous_handlers: dict[int, Any] = {}

        def _handle_shutdown_signal(signum: int, _frame: Any) -> None:
            try:
                sig_name = signal.Signals(signum).name
            except ValueError:
                sig_name = str(signum)
            logger.info("Получен сигнал %s — выполняется корректное завершение MyNet", sig_name)
            self._stop_event.set()

        try:
            if can_install_signals:
                for sig_name in ("SIGINT", "SIGTERM"):
                    sig_obj = getattr(signal, sig_name, None)
                    if sig_obj is None:
                        continue
                    try:
                        previous_handlers[int(sig_obj)] = signal.getsignal(sig_obj)
                        signal.signal(sig_obj, _handle_shutdown_signal)
                    except (OSError, ValueError):
                        pass

            self.start(
                run_initial_sync=run_initial_sync,
                run_initial_apply=run_initial_apply,
            )

            while not self._stop_event.wait(timeout=0.5):
                pass
        except KeyboardInterrupt:
            logger.info("Получен KeyboardInterrupt — выполняется корректное завершение MyNet")
        finally:
            if can_install_signals and previous_handlers:
                for signum, prev_handler in previous_handlers.items():
                    try:
                        signal.signal(signum, prev_handler)
                    except (OSError, ValueError):
                        pass
            self.stop()
