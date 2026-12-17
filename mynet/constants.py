"""System constants, Linux network isolation limits, and domain error hierarchy."""

from __future__ import annotations

from typing import Any

# Schema version and Amnezia container defaults
SCHEMA_VERSION: int = 1
AMNEZIA_CONTAINER_CANDIDATES: tuple[str, ...] = ("amnezia-awg2", "amnezia-awg")
AMNEZIA_CONTAINER_PREFIX: str = "amnezia-awg"
DEFAULT_AMNEZIA_INTERFACE: str = "awg0"
DEFAULT_AMNEZIA_GATEWAY_IP: str = "10.8.1.1"
DEFAULT_AMNEZIA_SUBNET: str = "10.8.1.0/24"
SUGGESTED_ALT_SUBNET: str = "10.8.2.0/24"
DEFAULT_AMNEZIA_CONFIG_DIR: str = "/opt/amnezia/awg"

# Linux network isolation prefixes and kernel limits
INTERFACE_PREFIX: str = "mynet"
MAX_INTERFACES: int = 99
IPTABLES_CHAIN_PREFIX: str = "MYNET_"
IPTABLES_STATS_CHAIN: str = "MYNET_STATS"
IPTABLES_STATS_IN_CHAIN: str = "MYNET_SC_IN"
IPTABLES_STATS_OUT_CHAIN: str = "MYNET_SC_OUT"
IPTABLES_STATS_CLIENT_IN_PREFIX: str = "MYNET_SCI_"
IPTABLES_STATS_CLIENT_OUT_PREFIX: str = "MYNET_SCO_"
IPTABLES_STATS_OTHER_IN_CHAIN: str = "MYNET_SCI_OTHER"
IPTABLES_STATS_OTHER_OUT_CHAIN: str = "MYNET_SCO_OTHER"
CLIENT_OTHER_ID: str = "__other__"
IPTABLES_MANGLE_PREROUTING_CHAIN: str = "MYNET_PREROUTING"
IPTABLES_CLASSIFY_CHAIN: str = "MYNET_CLASSIFY"
IPTABLES_RECLASSIFY_CHAIN: str = "MYNET_RECLASSIFY"
IPTABLES_MANGLE_FORWARD_CHAIN: str = "MYNET_MANGLE_FORWARD"
IPTABLES_MANGLE_INPUT_CHAIN: str = "MYNET_MANGLE_INPUT"
IPTABLES_MANGLE_OUTPUT_CHAIN: str = "MYNET_MANGLE_OUTPUT"
IPTABLES_FILTER_FORWARD_CHAIN: str = "MYNET_FILTER_FORWARD"
IPTABLES_NAT_PREROUTING_CHAIN: str = "MYNET_NAT_PREROUTING"
IPTABLES_NAT_POSTROUTING_CHAIN: str = "MYNET_NAT_POSTROUTING"
IPTABLES_SNI_CHAIN: str = "MYNET_SNI"
IPTABLES_WAIT_SECONDS: int = 5
IPSET_PREFIX: str = "mynet_"
IPSET_TMP_PREFIX: str = "mynet_tmp_"
IPSET_MAXNAMELEN: int = 31
IPSET_ID_MAX_LEN: int = 20
IPSET_ID_REGEX: str = r"^[a-z0-9_]{1,20}$"
IPSET_MIN_MAXELEM: int = 262144
IPSET_MAXELEM_FACTOR: float = 1.5
IPSET_MODES: tuple[str, ...] = ("static", "dynamic")
DEFAULT_IPSET_MODE: str = "static"
DEFAULT_DYNAMIC_IPSET_TTL: int = 86400
MIN_DYNAMIC_IPSET_TTL: int = 60
MAX_DYNAMIC_IPSET_TTL: int = 604800
DOMAIN_GROUP_ID_MAX_LEN: int = 20
DOMAIN_GROUP_ID_REGEX: str = r"^[a-z0-9_]{1,20}$"
DEFAULT_DNS_UPSTREAM_SERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
DEFAULT_DNS_LISTEN_PORT: int = 5353
MIN_DNS_LISTEN_PORT: int = 1024
MAX_DNS_LISTEN_PORT: int = 65535
DNSMASQ_CONF_PATH: str = "/tmp/mynet-dnsmasq.conf"
DNSMASQ_PID_PATH: str = "/tmp/mynet-dnsmasq.pid"
DOH_CANARY_DOMAINS: tuple[str, ...] = (
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
)
ROUTE_TABLE_MIN: int = 100
ROUTE_TABLE_MAX: int = 198
BLACKHOLE_ROUTE_TABLE: int = 199
IP_RULE_BASE_PRIORITY: int = 10000
IP_RULE_FWMARK_OFFSET: int = 10
IP_RULE_OIF_OFFSET: int = 200
IP_RULE_BLOCK_SIZE: int = 300
IP_RULE_MAX_PRIORITY: int = 32765
CONNMARK_LOW_MASK: int = 0x0000FFFF
CONNMARK_HIGH_MASK: int = 0xFFFF0000
CONNMARK_FULL_MASK: int = 0xFFFFFFFF
TUNNEL_MARK_BASE: int = 0x0100
DROP_MARK: int = 0x0200
DIR_LOCAL_MARK: int = 0x00010000
DIR_DIRECT_MARK: int = 0x00020000
DIR_ROUTE_MIN_INDEX: int = 0x0003
DIR_ROUTE_MAX_INDEX: int = 0xFFFF

# Traffic log (site usage) constants
TRAFFIC_LOG_NFLOG_GROUP: int = 42
TRAFFIC_LOG_DNS_LOG_PATH: str = "/tmp/mynet-dns.log"
TRAFFIC_LOG_DNS_LOG_MAX_BYTES: int = 2 * 1024 * 1024
TRAFFIC_LOG_DROP_INTERFACE_ID: str = "__drop__"
TRAFFIC_LOG_FLUSH_INTERVAL_SECONDS: float = 10.0

# Server network metrics constants
DEFAULT_HOST_SYS_NET_ROOT: str = "/host/sys/class/net"
MIN_SERVER_NETWORK_CAPACITY_MBPS: float = 1.0
MAX_SERVER_NETWORK_CAPACITY_MBPS: float = 100000.0

# Cascade inactivity reason codes (ADR-009)
CASCADE_REASON_MANUAL: str = "manual"
CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS: str = "no_enabled_domain_groups"
CASCADE_REASON_NO_ENABLED_IPSETS: str = "no_enabled_ipsets"
CASCADE_REASON_NO_ENABLED_INTERFACES: str = "no_enabled_interfaces"
CASCADE_REASON_TABLE_DISABLED: str = "table_disabled"

# AmneziaWG and routing domain constants
FORCED_PERSISTENT_KEEPALIVE: int = 25
DEFAULT_AWG_MTU: int = 1280
PROTOCOLS: tuple[str, ...] = ("awg1", "awg2")
ROUTE_ACTIONS: tuple[str, ...] = ("table", "direct", "drop")
AWG1_INT_PARAM_KEYS: tuple[str, ...] = ("jc", "jmin", "jmax", "s1", "s2")
AWG2_INT_PARAM_KEYS: tuple[str, ...] = ("s3", "s4")
AWG_HEADER_PARAM_KEYS: tuple[str, ...] = ("h1", "h2", "h3", "h4")
AWG2_INIT_PARAM_KEYS: tuple[str, ...] = ("i1", "i2", "i3", "i4", "i5")
ALL_AWG_PARAM_KEYS: tuple[str, ...] = (
    AWG1_INT_PARAM_KEYS
    + AWG2_INT_PARAM_KEYS
    + AWG_HEADER_PARAM_KEYS
    + AWG2_INIT_PARAM_KEYS
)

# Default local file paths
DEFAULT_SETTINGS_PATH: str = "configs/settings.json"
DEFAULT_DATA_DIR: str = "data"
DEFAULT_IPSETS_DIR: str = "data/ipsets"
DEFAULT_IPSETS_STATUS_PATH: str = "data/ipsets/status.json"
DEFAULT_DOMAIN_GROUPS_DIR: str = "data/domain_groups"
DEFAULT_DOMAIN_GROUPS_STATUS_PATH: str = "data/domain_groups/status.json"
DEFAULT_RUNTIME_STATE_PATH: str = "data/runtime_state.json"
DEFAULT_METRICS_DB_PATH: str = "data/metrics.db"
DEFAULT_AUTH_PATH: str = "data/auth.json"
DEFAULT_UI_SECRET_PATH: str = ".ui_secret"
DEFAULT_INITIAL_PASSWORD_PATH: str = ".admin_initial_password"


class MyNetError(Exception):
    """Base domain and REST API exception following the unified error contract."""

    code: str = "INTERNAL_ERROR"
    http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        http_status: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message: str = message
        self.code: str = code if code is not None else self.__class__.code
        self.http_status: int = (
            http_status if http_status is not None else self.__class__.http_status
        )
        self.details: dict[str, Any] = dict(details) if details is not None else {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize error payload for JSON REST API responses."""
        return {
            "error": self.message,
            "code": self.code,
            "details": dict(self.details),
        }


class BadRequestError(MyNetError):
    """HTTP 400 validation or protocol/subnet compatibility error."""

    code: str = "VALIDATION_ERROR"
    http_status: int = 400


class UnauthorizedError(MyNetError):
    """HTTP 401 missing/expired session or invalid credentials error."""

    code: str = "UNAUTHORIZED"
    http_status: int = 401


class NotFoundError(MyNetError):
    """HTTP 404 entity not found error."""

    code: str = "NOT_FOUND"
    http_status: int = 404


class ConflictError(MyNetError):
    """HTTP 409 referential integrity or uniqueness conflict error."""

    code: str = "ENTITY_IN_USE"
    http_status: int = 409
