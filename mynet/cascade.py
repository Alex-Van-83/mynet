"""Pure deterministic dependency cascade resolver and client-admin helpers (ADR-009)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from mynet.constants import (
    CASCADE_REASON_MANUAL,
    CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS,
    CASCADE_REASON_NO_ENABLED_INTERFACES,
    CASCADE_REASON_NO_ENABLED_IPSETS,
    CASCADE_REASON_TABLE_DISABLED,
    DEFAULT_IPSET_MODE,
)

__all__ = [
    "EntityEffectiveState",
    "CascadeState",
    "is_client_active_admin",
    "get_active_admin_client_id",
    "resolve_effective_states",
]


@dataclass(frozen=True, slots=True)
class EntityEffectiveState:
    """Computed manual and effective runtime activity state of a single entity."""

    enabled: bool
    effective_enabled: bool
    cascade_disabled: bool
    disabled_reasons: tuple[str, ...] = ()

    def to_api_fields(self) -> dict[str, Any]:
        """Serialize cascade state fields for JSON REST API responses."""
        return {
            "enabled": self.enabled,
            "effective_enabled": self.effective_enabled,
            "cascade_disabled": self.cascade_disabled,
            "disabled_reasons": list(self.disabled_reasons),
        }


@dataclass(frozen=True, slots=True)
class CascadeState:
    """Full effective state snapshot across all MyNet entities."""

    interfaces: dict[str, EntityEffectiveState]
    tables: dict[str, EntityEffectiveState]
    domain_groups: dict[str, EntityEffectiveState]
    ipsets: dict[str, EntityEffectiveState]
    routes: dict[str, EntityEffectiveState]
    enabled_interface_ids_by_table: dict[str, tuple[str, ...]]
    active_domain_group_ids_by_ipset: dict[str, tuple[str, ...]]
    active_ipset_ids_by_route: dict[str, tuple[str, ...]]
    active_admin_client_id: str | None
    disabled_client_ids: frozenset[str]


def _clean_id(value: Any) -> str:
    """Normalize an entity identifier to a trimmed string (empty if missing)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _iter_mappings(value: Any) -> list[Mapping[str, Any]]:
    """Safely extract Mapping items from a sequence-like section."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _unique_clean_ids(raw: Any) -> tuple[str, ...]:
    """Return unique non-empty normalized IDs preserving original order."""
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return ()
    seen: set[str] = set()
    result: list[str] = []
    for entry in raw:
        cid = _clean_id(entry)
        if not cid or cid in seen:
            continue
        seen.add(cid)
        result.append(cid)
    return tuple(result)


def _flag_default_false(item: Mapping[str, Any], key: str = "enabled") -> bool:
    """Read a boolean flag defaulting to False when missing or None."""
    return bool(item.get(key, False))


def _flag_default_true(item: Mapping[str, Any], key: str = "enabled") -> bool:
    """Read a boolean flag defaulting to True when missing or None."""
    raw = item.get(key)
    if raw is None:
        return True
    return bool(raw)


def is_client_active_admin(client: Mapping[str, Any]) -> bool:
    """Return True iff client is a live, enabled administrator in Amnezia."""
    if not isinstance(client, Mapping):
        return False
    present = bool(client.get("present_in_amnezia", True))
    enabled = _flag_default_true(client, "enabled")
    is_admin = bool(client.get("is_admin", False))
    return present and enabled and is_admin


def get_active_admin_client_id(
    clients: Sequence[Mapping[str, Any]] | None,
) -> str | None:
    """Return cleaned ID of the first active admin client, or None."""
    if not isinstance(clients, Sequence) or isinstance(clients, (str, bytes, bytearray)):
        return None
    for client in clients:
        if not is_client_active_admin(client):
            continue
        cid = _clean_id(client.get("id"))
        if cid:
            return cid
    return None


def resolve_effective_states(settings: Mapping[str, Any]) -> CascadeState:
    """Compute effective states for all entities using non-destructive ADR-009 cascade.

    Left branch (matching):  domain_groups -> ipsets -> routes
    Right branch (egress):   interfaces -> tables -> routes
    Clients:                 active admin ID + disabled client IDs
    """
    cfg: Mapping[str, Any] = settings if isinstance(settings, Mapping) else {}

    # 1. Interfaces (right branch root)
    interfaces: dict[str, EntityEffectiveState] = {}
    for item in _iter_mappings(cfg.get("interfaces")):
        iid = _clean_id(item.get("id"))
        if not iid:
            continue
        enabled = _flag_default_false(item, "enabled")
        interfaces[iid] = EntityEffectiveState(
            enabled=enabled,
            effective_enabled=enabled,
            cascade_disabled=False,
            disabled_reasons=() if enabled else (CASCADE_REASON_MANUAL,),
        )

    # 2. Tables (right branch: interfaces -> tables)
    tables: dict[str, EntityEffectiveState] = {}
    enabled_interface_ids_by_table: dict[str, tuple[str, ...]] = {}
    for item in _iter_mappings(cfg.get("tables")):
        tid = _clean_id(item.get("id"))
        if not tid:
            continue
        enabled = _flag_default_true(item, "enabled")
        iface_ids = _unique_clean_ids(item.get("interface_ids"))
        enabled_ids = tuple(
            iid
            for iid in iface_ids
            if iid in interfaces and interfaces[iid].effective_enabled
        )
        enabled_interface_ids_by_table[tid] = enabled_ids
        if not enabled:
            tables[tid] = EntityEffectiveState(
                enabled=False,
                effective_enabled=False,
                cascade_disabled=False,
                disabled_reasons=(CASCADE_REASON_MANUAL,),
            )
        elif not enabled_ids:
            tables[tid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_INTERFACES,),
            )
        else:
            tables[tid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=True,
                cascade_disabled=False,
                disabled_reasons=(),
            )

    # 3. Domain groups (left branch root)
    domain_groups: dict[str, EntityEffectiveState] = {}
    for item in _iter_mappings(cfg.get("domain_groups")):
        gid = _clean_id(item.get("id"))
        if not gid:
            continue
        enabled = _flag_default_true(item, "enabled")
        domain_groups[gid] = EntityEffectiveState(
            enabled=enabled,
            effective_enabled=enabled,
            cascade_disabled=False,
            disabled_reasons=() if enabled else (CASCADE_REASON_MANUAL,),
        )

    # 4. Ipsets (left branch: domain_groups -> ipsets)
    ipsets: dict[str, EntityEffectiveState] = {}
    active_domain_group_ids_by_ipset: dict[str, tuple[str, ...]] = {}
    for item in _iter_mappings(cfg.get("ipsets")):
        sid = _clean_id(item.get("id"))
        if not sid:
            continue
        enabled = _flag_default_true(item, "enabled")
        mode = str(item.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
        if mode != "dynamic":
            active_domain_group_ids_by_ipset[sid] = ()
            ipsets[sid] = EntityEffectiveState(
                enabled=enabled,
                effective_enabled=enabled,
                cascade_disabled=False,
                disabled_reasons=() if enabled else (CASCADE_REASON_MANUAL,),
            )
            continue

        dg_ids = _unique_clean_ids(item.get("domain_group_ids"))
        active_dg_ids = tuple(
            gid
            for gid in dg_ids
            if gid in domain_groups and domain_groups[gid].effective_enabled
        )
        active_domain_group_ids_by_ipset[sid] = active_dg_ids
        if not enabled:
            ipsets[sid] = EntityEffectiveState(
                enabled=False,
                effective_enabled=False,
                cascade_disabled=False,
                disabled_reasons=(CASCADE_REASON_MANUAL,),
            )
        elif not active_dg_ids:
            ipsets[sid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS,),
            )
        else:
            ipsets[sid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=True,
                cascade_disabled=False,
                disabled_reasons=(),
            )

    # 5. Routes (convergence point: ipsets -> routes <- tables)
    routes: dict[str, EntityEffectiveState] = {}
    active_ipset_ids_by_route: dict[str, tuple[str, ...]] = {}
    for item in _iter_mappings(cfg.get("routes")):
        rid = _clean_id(item.get("id"))
        if not rid:
            continue
        enabled = _flag_default_false(item, "enabled")
        ipset_ids = _unique_clean_ids(item.get("ipset_ids"))
        active_ipsets = tuple(
            sid
            for sid in ipset_ids
            if sid in ipsets and ipsets[sid].effective_enabled
        )
        active_ipset_ids_by_route[rid] = active_ipsets
        if not enabled:
            routes[rid] = EntityEffectiveState(
                enabled=False,
                effective_enabled=False,
                cascade_disabled=False,
                disabled_reasons=(CASCADE_REASON_MANUAL,),
            )
            continue

        reasons: list[str] = []
        if ipset_ids and not active_ipsets:
            reasons.append(CASCADE_REASON_NO_ENABLED_IPSETS)

        action = str(item.get("action") or "").strip().lower()
        if action == "table":
            tid = _clean_id(item.get("table_id"))
            tbl_state = tables.get(tid)
            if tbl_state is not None and not tbl_state.effective_enabled:
                reasons.append(CASCADE_REASON_TABLE_DISABLED)

        if reasons:
            routes[rid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=tuple(reasons),
            )
        else:
            routes[rid] = EntityEffectiveState(
                enabled=True,
                effective_enabled=True,
                cascade_disabled=False,
                disabled_reasons=(),
            )

    # 6. Clients (admin role and disabled IDs)
    raw_clients = _iter_mappings(cfg.get("clients"))
    active_admin_client_id = get_active_admin_client_id(raw_clients)
    disabled_client_ids = frozenset(
        cid
        for item in raw_clients
        if (cid := _clean_id(item.get("id"))) and not _flag_default_true(item, "enabled")
    )

    return CascadeState(
        interfaces=interfaces,
        tables=tables,
        domain_groups=domain_groups,
        ipsets=ipsets,
        routes=routes,
        enabled_interface_ids_by_table=enabled_interface_ids_by_table,
        active_domain_group_ids_by_ipset=active_domain_group_ids_by_ipset,
        active_ipset_ids_by_route=active_ipset_ids_by_route,
        active_admin_client_id=active_admin_client_id,
        disabled_client_ids=disabled_client_ids,
    )
