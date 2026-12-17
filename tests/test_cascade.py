"""Unit tests for mynet.cascade and ADR-009 cascade constants."""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError
import unittest
from typing import Any

from mynet import cascade, constants
from mynet.cascade import (
    CascadeState,
    EntityEffectiveState,
    get_active_admin_client_id,
    is_client_active_admin,
    resolve_effective_states,
)
from mynet.constants import (
    CASCADE_REASON_MANUAL,
    CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS,
    CASCADE_REASON_NO_ENABLED_INTERFACES,
    CASCADE_REASON_NO_ENABLED_IPSETS,
    CASCADE_REASON_TABLE_DISABLED,
    IPTABLES_RECLASSIFY_CHAIN,
)


def _base_settings() -> dict[str, Any]:
    """Build a full baseline settings payload with all entities enabled."""
    return {
        "interfaces": [
            {"id": "if_1", "enabled": True},
            {"id": "if_2", "enabled": True},
        ],
        "tables": [
            {"id": "tbl_main", "interface_ids": ["if_1", "if_2"], "enabled": True},
            {"id": "tbl_alt", "interface_ids": ["if_1"], "enabled": True},
        ],
        "domain_groups": [
            {"id": "dg_1", "enabled": True},
            {"id": "dg_2", "enabled": True},
        ],
        "ipsets": [
            {"id": "set_static", "mode": "static", "enabled": True},
            {
                "id": "set_dyn",
                "mode": "dynamic",
                "domain_group_ids": ["dg_1", "dg_2"],
                "enabled": True,
            },
        ],
        "routes": [
            {
                "id": "rt_table_both",
                "action": "table",
                "table_id": "tbl_main",
                "ipset_ids": ["set_dyn", "set_static"],
                "enabled": True,
            },
            {
                "id": "rt_table_dyn_only",
                "action": "table",
                "table_id": "tbl_main",
                "ipset_ids": ["set_dyn"],
                "enabled": True,
            },
            {
                "id": "rt_table_all_ip",
                "action": "table",
                "table_id": "tbl_main",
                "ipset_ids": [],
                "enabled": True,
            },
            {
                "id": "rt_direct",
                "action": "direct",
                "ipset_ids": ["set_dyn"],
                "enabled": True,
            },
            {
                "id": "rt_drop",
                "action": "drop",
                "ipset_ids": [],
                "enabled": True,
            },
        ],
        "clients": [
            {
                "id": "cl_admin",
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": True,
            },
            {
                "id": "cl_user",
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": False,
            },
        ],
    }


class CascadeConstantsAndTypesTests(unittest.TestCase):
    """Tests for ADR-009 constants, exports, and EntityEffectiveState serialization."""

    def test_constants_values(self) -> None:
        self.assertEqual(IPTABLES_RECLASSIFY_CHAIN, "MYNET_RECLASSIFY")
        self.assertEqual(constants.IPTABLES_RECLASSIFY_CHAIN, "MYNET_RECLASSIFY")
        self.assertEqual(CASCADE_REASON_MANUAL, "manual")
        self.assertEqual(
            CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS,
            "no_enabled_domain_groups",
        )
        self.assertEqual(CASCADE_REASON_NO_ENABLED_IPSETS, "no_enabled_ipsets")
        self.assertEqual(
            CASCADE_REASON_NO_ENABLED_INTERFACES,
            "no_enabled_interfaces",
        )
        self.assertEqual(CASCADE_REASON_TABLE_DISABLED, "table_disabled")

    def test_module_all_exports(self) -> None:
        self.assertEqual(
            set(cascade.__all__),
            {
                "EntityEffectiveState",
                "CascadeState",
                "is_client_active_admin",
                "get_active_admin_client_id",
                "resolve_effective_states",
            },
        )

    def test_entity_effective_state_to_api_fields_and_immutability(self) -> None:
        state = EntityEffectiveState(
            enabled=True,
            effective_enabled=False,
            cascade_disabled=True,
            disabled_reasons=(
                CASCADE_REASON_NO_ENABLED_IPSETS,
                CASCADE_REASON_TABLE_DISABLED,
            ),
        )
        api_fields = state.to_api_fields()
        self.assertEqual(
            api_fields,
            {
                "enabled": True,
                "effective_enabled": False,
                "cascade_disabled": True,
                "disabled_reasons": ["no_enabled_ipsets", "table_disabled"],
            },
        )
        self.assertIsInstance(api_fields["disabled_reasons"], list)
        # Mutating returned dict/list must not affect the frozen dataclass
        api_fields["disabled_reasons"].append("mutated")
        self.assertEqual(
            state.disabled_reasons,
            ("no_enabled_ipsets", "table_disabled"),
        )
        with self.assertRaises(FrozenInstanceError):
            state.enabled = False  # type: ignore[misc]

        full = resolve_effective_states({})
        with self.assertRaises(FrozenInstanceError):
            full.active_admin_client_id = "x"  # type: ignore[misc]


class BackwardCompatibilityAndRobustnessTests(unittest.TestCase):
    """Tests for legacy settings.json compatibility and malformed/empty inputs."""

    def test_legacy_settings_without_enabled_and_is_admin(self) -> None:
        legacy: dict[str, Any] = {
            "interfaces": [
                {"id": "if_missing_enabled"},
                {"id": "if_none_enabled", "enabled": None},
                {"id": "if_on", "enabled": True},
            ],
            "tables": [
                {"id": "tbl_legacy", "interface_ids": ["if_on"]},
                {"id": "tbl_none", "interface_ids": ["if_on"], "enabled": None},
            ],
            "domain_groups": [
                {"id": "dg_legacy"},
                {"id": "dg_none", "enabled": None},
            ],
            "ipsets": [
                {"id": "set_legacy_static"},
                {
                    "id": "set_legacy_dyn",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_legacy"],
                    "enabled": None,
                },
            ],
            "routes": [
                {
                    "id": "rt_missing_enabled",
                    "action": "table",
                    "table_id": "tbl_legacy",
                    "ipset_ids": ["set_legacy_static"],
                },
                {
                    "id": "rt_none_enabled",
                    "action": "direct",
                    "ipset_ids": [],
                    "enabled": None,
                },
                {
                    "id": "rt_on",
                    "action": "table",
                    "table_id": "tbl_legacy",
                    "ipset_ids": ["set_legacy_dyn"],
                    "enabled": True,
                },
            ],
            "clients": [
                {"id": "cl_legacy_1"},
                {"id": "cl_legacy_2", "enabled": None},
            ],
        }

        res = resolve_effective_states(legacy)

        # interfaces default to False
        self.assertEqual(
            res.interfaces["if_missing_enabled"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.interfaces["if_none_enabled"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertTrue(res.interfaces["if_on"].effective_enabled)

        # tables default to True
        self.assertEqual(
            res.tables["tbl_legacy"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.tables["tbl_none"],
            EntityEffectiveState(True, True, False, ()),
        )

        # domain_groups default to True
        self.assertEqual(
            res.domain_groups["dg_legacy"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.domain_groups["dg_none"],
            EntityEffectiveState(True, True, False, ()),
        )

        # ipsets default to True and mode="static"
        self.assertEqual(
            res.ipsets["set_legacy_static"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.active_domain_group_ids_by_ipset["set_legacy_static"],
            (),
        )
        self.assertEqual(
            res.ipsets["set_legacy_dyn"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.active_domain_group_ids_by_ipset["set_legacy_dyn"],
            ("dg_legacy",),
        )

        # routes default to False
        self.assertEqual(
            res.routes["rt_missing_enabled"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.routes["rt_none_enabled"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.routes["rt_on"],
            EntityEffectiveState(True, True, False, ()),
        )

        # clients default to enabled=True, is_admin=False
        self.assertIsNone(res.active_admin_client_id)
        self.assertEqual(res.disabled_client_ids, frozenset())

    def test_missing_or_none_sections_handled_safely(self) -> None:
        empty = resolve_effective_states({})
        self.assertEqual(empty.interfaces, {})
        self.assertEqual(empty.tables, {})
        self.assertEqual(empty.domain_groups, {})
        self.assertEqual(empty.ipsets, {})
        self.assertEqual(empty.routes, {})
        self.assertEqual(empty.enabled_interface_ids_by_table, {})
        self.assertEqual(empty.active_domain_group_ids_by_ipset, {})
        self.assertEqual(empty.active_ipset_ids_by_route, {})
        self.assertIsNone(empty.active_admin_client_id)
        self.assertEqual(empty.disabled_client_ids, frozenset())

        nones = resolve_effective_states(
            {
                "interfaces": None,
                "tables": None,
                "domain_groups": None,
                "ipsets": None,
                "routes": None,
                "clients": None,
            }
        )
        self.assertEqual(nones, empty)

        # Non-mapping top-level or entries with blank ids are ignored safely
        non_map = resolve_effective_states(None)  # type: ignore[arg-type]
        self.assertEqual(non_map, empty)

    def test_deduplication_and_order_preservation(self) -> None:
        settings: dict[str, Any] = {
            "interfaces": [
                {"id": "if_2", "enabled": True},
                {"id": "if_1", "enabled": True},
                {"id": "if_off", "enabled": False},
            ],
            "tables": [
                {
                    "id": "tbl_1",
                    "interface_ids": ["if_2", "if_off", "if_1", "if_2", " ", "missing"],
                    "enabled": True,
                }
            ],
            "domain_groups": [
                {"id": "dg_b", "enabled": True},
                {"id": "dg_a", "enabled": True},
                {"id": "dg_off", "enabled": False},
            ],
            "ipsets": [
                {
                    "id": "set_1",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_b", "dg_off", "dg_a", "dg_b", "missing"],
                    "enabled": True,
                },
                {
                    "id": "set_2",
                    "mode": "static",
                    "enabled": True,
                },
            ],
            "routes": [
                {
                    "id": "rt_1",
                    "action": "table",
                    "table_id": "tbl_1",
                    "ipset_ids": ["set_2", "set_1", "set_2", "missing", ""],
                    "enabled": True,
                }
            ],
        }
        res = resolve_effective_states(settings)
        self.assertEqual(res.enabled_interface_ids_by_table["tbl_1"], ("if_2", "if_1"))
        self.assertEqual(
            res.active_domain_group_ids_by_ipset["set_1"],
            ("dg_b", "dg_a"),
        )
        self.assertEqual(
            res.active_ipset_ids_by_route["rt_1"],
            ("set_2", "set_1"),
        )


class LeftBranchCascadeTests(unittest.TestCase):
    """Tests for domain_groups -> ipsets -> routes cascade branch."""

    def test_disable_one_of_two_domain_groups_narrows_ipset_keeps_active(self) -> None:
        settings = _base_settings()
        settings["domain_groups"][0]["enabled"] = False  # dg_1 off, dg_2 on

        res = resolve_effective_states(settings)

        self.assertEqual(
            res.domain_groups["dg_1"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.domain_groups["dg_2"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(res.active_domain_group_ids_by_ipset["set_dyn"], ("dg_2",))
        self.assertEqual(
            res.ipsets["set_dyn"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertTrue(res.routes["rt_table_dyn_only"].effective_enabled)
        self.assertEqual(
            res.active_ipset_ids_by_route["rt_table_dyn_only"],
            ("set_dyn",),
        )

    def test_disable_last_domain_group_pauses_ipset_and_dependent_routes(self) -> None:
        settings = _base_settings()
        settings["domain_groups"][0]["enabled"] = False
        settings["domain_groups"][1]["enabled"] = False

        res = resolve_effective_states(settings)

        self.assertEqual(res.active_domain_group_ids_by_ipset["set_dyn"], ())
        self.assertEqual(
            res.ipsets["set_dyn"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_DOMAIN_GROUPS,),
            ),
        )
        # Static ipset is untouched
        self.assertEqual(
            res.ipsets["set_static"],
            EntityEffectiveState(True, True, False, ()),
        )

        # Route with only set_dyn is cascade-paused
        self.assertEqual(res.active_ipset_ids_by_route["rt_table_dyn_only"], ())
        self.assertEqual(
            res.routes["rt_table_dyn_only"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_IPSETS,),
            ),
        )
        # Direct route with only set_dyn is also cascade-paused
        self.assertEqual(
            res.routes["rt_direct"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_IPSETS,),
            ),
        )

        # Route with set_dyn + set_static stays active using only set_static
        self.assertEqual(
            res.active_ipset_ids_by_route["rt_table_both"],
            ("set_static",),
        )
        self.assertEqual(
            res.routes["rt_table_both"],
            EntityEffectiveState(True, True, False, ()),
        )

        # Routes with ipset_ids == [] are never affected by left branch
        self.assertEqual(res.active_ipset_ids_by_route["rt_table_all_ip"], ())
        self.assertTrue(res.routes["rt_table_all_ip"].effective_enabled)
        self.assertTrue(res.routes["rt_drop"].effective_enabled)

    def test_disable_one_of_two_ipsets_in_route(self) -> None:
        settings = _base_settings()
        settings["ipsets"][0]["enabled"] = False  # set_static manually off

        res = resolve_effective_states(settings)

        self.assertEqual(
            res.ipsets["set_static"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.active_ipset_ids_by_route["rt_table_both"],
            ("set_dyn",),
        )
        self.assertTrue(res.routes["rt_table_both"].effective_enabled)

    def test_route_with_empty_ipsets_unaffected_even_when_all_ipsets_off(self) -> None:
        settings = _base_settings()
        for ipset in settings["ipsets"]:
            ipset["enabled"] = False

        res = resolve_effective_states(settings)

        self.assertEqual(res.active_ipset_ids_by_route["rt_table_all_ip"], ())
        self.assertEqual(
            res.routes["rt_table_all_ip"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.routes["rt_drop"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.routes["rt_table_both"],
            EntityEffectiveState(
                True,
                False,
                True,
                (CASCADE_REASON_NO_ENABLED_IPSETS,),
            ),
        )


class RightBranchCascadeTests(unittest.TestCase):
    """Tests for interfaces -> tables -> routes cascade branch."""

    def test_disable_one_of_two_tunnels_keeps_table_and_routes_active(self) -> None:
        settings = _base_settings()
        settings["interfaces"][0]["enabled"] = False  # if_1 off, if_2 on

        res = resolve_effective_states(settings)

        self.assertEqual(
            res.interfaces["if_1"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(res.enabled_interface_ids_by_table["tbl_main"], ("if_2",))
        self.assertEqual(
            res.tables["tbl_main"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertTrue(res.routes["rt_table_both"].effective_enabled)

        # tbl_alt had only if_1, so it is cascade-paused
        self.assertEqual(res.enabled_interface_ids_by_table["tbl_alt"], ())
        self.assertEqual(
            res.tables["tbl_alt"],
            EntityEffectiveState(
                True,
                False,
                True,
                (CASCADE_REASON_NO_ENABLED_INTERFACES,),
            ),
        )

    def test_disable_last_tunnel_pauses_table_and_table_routes_only(self) -> None:
        settings = _base_settings()
        settings["interfaces"][0]["enabled"] = False
        settings["interfaces"][1]["enabled"] = False

        res = resolve_effective_states(settings)

        self.assertEqual(res.enabled_interface_ids_by_table["tbl_main"], ())
        self.assertEqual(
            res.tables["tbl_main"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_NO_ENABLED_INTERFACES,),
            ),
        )

        # action="table" routes are cascade-paused with table_disabled
        for rid in ("rt_table_both", "rt_table_dyn_only", "rt_table_all_ip"):
            self.assertEqual(
                res.routes[rid],
                EntityEffectiveState(
                    enabled=True,
                    effective_enabled=False,
                    cascade_disabled=True,
                    disabled_reasons=(CASCADE_REASON_TABLE_DISABLED,),
                ),
            )

        # action="direct" and action="drop" routes are unaffected
        self.assertEqual(
            res.routes["rt_direct"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            res.routes["rt_drop"],
            EntityEffectiveState(True, True, False, ()),
        )

    def test_manual_disable_table_keeps_tunnels_and_other_tables_active(self) -> None:
        settings = _base_settings()
        settings["tables"][0]["enabled"] = False  # tbl_main manually off

        res = resolve_effective_states(settings)

        # Tunnels remain active
        self.assertTrue(res.interfaces["if_1"].effective_enabled)
        self.assertTrue(res.interfaces["if_2"].effective_enabled)
        self.assertEqual(
            res.enabled_interface_ids_by_table["tbl_main"],
            ("if_1", "if_2"),
        )

        # tbl_main is manually disabled (not cascade_disabled)
        self.assertEqual(
            res.tables["tbl_main"],
            EntityEffectiveState(
                enabled=False,
                effective_enabled=False,
                cascade_disabled=False,
                disabled_reasons=(CASCADE_REASON_MANUAL,),
            ),
        )

        # tbl_alt sharing if_1 remains active
        self.assertEqual(
            res.tables["tbl_alt"],
            EntityEffectiveState(True, True, False, ()),
        )

        # Routes pointing to tbl_main are cascade-paused
        self.assertEqual(
            res.routes["rt_table_all_ip"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(CASCADE_REASON_TABLE_DISABLED,),
            ),
        )

    def test_route_referencing_unknown_table_does_not_get_table_disabled(self) -> None:
        settings = _base_settings()
        settings["routes"].append(
            {
                "id": "rt_orphan_table",
                "action": "table",
                "table_id": "tbl_does_not_exist",
                "ipset_ids": [],
                "enabled": True,
            }
        )
        res = resolve_effective_states(settings)
        self.assertEqual(
            res.routes["rt_orphan_table"],
            EntityEffectiveState(True, True, False, ()),
        )


class CombinedCascadeAndRecoveryTests(unittest.TestCase):
    """Tests for combined reasons, manual precedence, and automatic recovery."""

    def test_combined_left_and_right_reasons_on_route(self) -> None:
        settings = _base_settings()
        settings["domain_groups"][0]["enabled"] = False
        settings["domain_groups"][1]["enabled"] = False
        settings["tables"][0]["enabled"] = False  # tbl_main off

        res = resolve_effective_states(settings)

        self.assertEqual(
            res.routes["rt_table_dyn_only"],
            EntityEffectiveState(
                enabled=True,
                effective_enabled=False,
                cascade_disabled=True,
                disabled_reasons=(
                    CASCADE_REASON_NO_ENABLED_IPSETS,
                    CASCADE_REASON_TABLE_DISABLED,
                ),
            ),
        )

    def test_manual_disable_parent_while_children_disabled_reports_manual_only(self) -> None:
        settings = _base_settings()
        # Disable all children
        settings["domain_groups"][0]["enabled"] = False
        settings["domain_groups"][1]["enabled"] = False
        settings["interfaces"][0]["enabled"] = False
        settings["interfaces"][1]["enabled"] = False
        # Also manually disable parents
        settings["ipsets"][1]["enabled"] = False  # set_dyn
        settings["tables"][0]["enabled"] = False  # tbl_main
        settings["routes"][1]["enabled"] = False  # rt_table_dyn_only

        res = resolve_effective_states(settings)

        self.assertEqual(
            res.ipsets["set_dyn"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.tables["tbl_main"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )
        self.assertEqual(
            res.routes["rt_table_dyn_only"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )

    def test_auto_recovery_and_non_mutation_of_settings(self) -> None:
        settings = _base_settings()
        # Manually disable one route to ensure it stays disabled on recovery
        settings["routes"][0]["enabled"] = False  # rt_table_both
        snapshot_before = copy.deepcopy(settings)

        # Turn off leaf dependencies on both branches
        settings["domain_groups"][0]["enabled"] = False
        settings["domain_groups"][1]["enabled"] = False
        settings["interfaces"][0]["enabled"] = False
        settings["interfaces"][1]["enabled"] = False

        paused = resolve_effective_states(settings)
        self.assertTrue(paused.ipsets["set_dyn"].cascade_disabled)
        self.assertTrue(paused.tables["tbl_main"].cascade_disabled)
        self.assertTrue(paused.routes["rt_table_dyn_only"].cascade_disabled)
        self.assertFalse(paused.routes["rt_table_both"].cascade_disabled)
        self.assertEqual(
            paused.routes["rt_table_both"].disabled_reasons,
            (CASCADE_REASON_MANUAL,),
        )

        # Re-enable one domain group and one tunnel
        settings["domain_groups"][0]["enabled"] = True
        settings["interfaces"][1]["enabled"] = True

        recovered = resolve_effective_states(settings)
        self.assertEqual(
            recovered.ipsets["set_dyn"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            recovered.tables["tbl_main"],
            EntityEffectiveState(True, True, False, ()),
        )
        self.assertEqual(
            recovered.routes["rt_table_dyn_only"],
            EntityEffectiveState(True, True, False, ()),
        )
        # Manually disabled route must stay off
        self.assertEqual(
            recovered.routes["rt_table_both"],
            EntityEffectiveState(False, False, False, (CASCADE_REASON_MANUAL,)),
        )

        # Verify resolver does not mutate input settings
        snapshot_after_toggle = copy.deepcopy(settings)
        resolve_effective_states(settings)
        self.assertEqual(settings, snapshot_after_toggle)
        # Verify bindings were never modified
        self.assertEqual(
            settings["tables"][0]["interface_ids"],
            snapshot_before["tables"][0]["interface_ids"],
        )
        self.assertEqual(
            settings["ipsets"][1]["domain_group_ids"],
            snapshot_before["ipsets"][1]["domain_group_ids"],
        )
        self.assertEqual(
            settings["routes"][1]["ipset_ids"],
            snapshot_before["routes"][1]["ipset_ids"],
        )


class ClientAdminHelpersTests(unittest.TestCase):
    """Tests for is_client_active_admin, get_active_admin_client_id, and disabled_client_ids."""

    def test_is_client_active_admin_cases(self) -> None:
        # Live enabled admin
        self.assertTrue(
            is_client_active_admin(
                {
                    "id": "c1",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                }
            )
        )
        # Missing present_in_amnezia and enabled default to True
        self.assertTrue(is_client_active_admin({"id": "c1", "is_admin": True}))
        # enabled=None defaults to True
        self.assertTrue(
            is_client_active_admin({"id": "c1", "enabled": None, "is_admin": True})
        )
        # Removed in Amnezia -> False
        self.assertFalse(
            is_client_active_admin(
                {
                    "id": "c1",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": True,
                }
            )
        )
        # Disabled admin -> False
        self.assertFalse(
            is_client_active_admin(
                {
                    "id": "c1",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": True,
                }
            )
        )
        # Non-admin -> False
        self.assertFalse(
            is_client_active_admin(
                {
                    "id": "c1",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                }
            )
        )
        self.assertFalse(is_client_active_admin({"id": "c1"}))
        # Non-mapping inputs -> False
        self.assertFalse(is_client_active_admin(None))  # type: ignore[arg-type]
        self.assertFalse(is_client_active_admin("c1"))  # type: ignore[arg-type]

    def test_get_active_admin_client_id_cases(self) -> None:
        self.assertIsNone(get_active_admin_client_id(None))
        self.assertIsNone(get_active_admin_client_id([]))
        self.assertIsNone(
            get_active_admin_client_id(
                [
                    {"id": "c1", "present_in_amnezia": True, "enabled": True},
                    {
                        "id": "c2",
                        "present_in_amnezia": False,
                        "enabled": True,
                        "is_admin": True,
                    },
                    {
                        "id": "c3",
                        "present_in_amnezia": True,
                        "enabled": False,
                        "is_admin": True,
                    },
                ]
            )
        )
        # Blank id skipped, returns trimmed first valid active admin id
        self.assertEqual(
            get_active_admin_client_id(
                [
                    {"id": "   ", "is_admin": True},
                    {"id": "  admin_1  ", "is_admin": True},
                    {"id": "admin_2", "is_admin": True},
                ]
            ),
            "admin_1",
        )

    def test_resolve_effective_states_clients_summary(self) -> None:
        settings: dict[str, Any] = {
            "clients": [
                {
                    "id": "cl_removed_admin",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": " cl_live_admin ",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": "cl_disabled_1",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": False,
                },
                {
                    "id": "cl_disabled_removed",
                    "present_in_amnezia": False,
                    "enabled": False,
                },
                {
                    "id": "cl_enabled_default",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cl_enabled_none",
                    "present_in_amnezia": True,
                    "enabled": None,
                },
                {
                    "id": "   ",
                    "enabled": False,
                },
            ]
        }

        res = resolve_effective_states(settings)

        self.assertEqual(res.active_admin_client_id, "cl_live_admin")
        self.assertEqual(
            res.disabled_client_ids,
            frozenset({"cl_disabled_1", "cl_disabled_removed"}),
        )


if __name__ == "__main__":
    unittest.main()
