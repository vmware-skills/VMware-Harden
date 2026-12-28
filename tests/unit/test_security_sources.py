"""Historical claims require exact source bindings; no JSON flag proves current state."""

import copy

import pytest

from vmware_harden.security_sources import SourceContractError, identity_comparison, parse_source


@pytest.fixture
def payload():
    return {
        "schema_version": 1,
        "kind": "security_report_evidence",
        "source_id": "fixture.source",
        "target": "lab",
        "snapshot_id": "s",
        "observed_at_utc": "2026-12-28T10:00:30Z",
        "assets": [
            {
                "asset_id": "lab::host",
                "state_hash": "b" * 64,
                "identity": {
                    "vcenter_instance_uuid": "11111111-1111-4111-8111-111111111111",
                    "entity_type": "HostSystem",
                    "entity_id": "host-42",
                },
                "not_applicable_rules": [
                    {
                        "baseline_id": "base",
                        "rule_id": "r",
                        "rule_fingerprint": "a" * 64,
                        "basis": "object_kind_outside_rule_applicability",
                        "evidence_ref": "fixture:na-1",
                    }
                ],
            }
        ],
    }


def test_parsed_source_remains_unverified_historical(payload):
    value = parse_source(payload)
    assert value["scope"] == "provided_unverified_historical"
    assert value["current_effective"] == "unknown"
    assert (
        value["assets"]["lab::host"]["not_applicable_rules"][("base", "r")]["basis"]
        == "object_kind_outside_rule_applicability"
    )


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": True},
        {"schema_version": 2},
        {"verified": True},
        {"kind": "deployment_runtime_evidence"},
        {"observed_at_utc": "2026-12-28T10:00:30"},
        {"source_id": "password=PRIVATE-SENTINEL"},
    ],
)
def test_closed_source_contract_does_not_promote_flags_or_unknown_kinds(payload, change):
    payload.update(change)
    with pytest.raises(SourceContractError) as exc:
        parse_source(payload)
    assert "PRIVATE-SENTINEL" not in str(exc.value)


@pytest.mark.parametrize(
    "change",
    [
        {
            "identity": {
                "vcenter_instance_uuid": "11111111-1111-4111-8111-111111111111",
                "entity_type": "VirtualMachine",
                "entity_id": "vm-42",
            }
        },
        {
            "identity": {
                "vcenter_instance_uuid": "not-uuid",
                "entity_type": "HostSystem",
                "entity_id": "host-42",
            }
        },
        {"state_hash": "not-a-digest"},
        {"verified": True},
        {
            "identity": {
                "vcenter_instance_uuid": "11111111-1111-4111-8111-111111111111",
                "entity_type": [],
                "entity_id": "host-42",
            }
        },
    ],
)
def test_incomplete_or_forged_asset_evidence_is_not_an_identity_proof(payload, change):
    payload["assets"][0].update(change)
    with pytest.raises(SourceContractError):
        parse_source(payload)


def test_reused_moid_with_different_vcenter_or_vm_instance_is_different(payload):
    first = parse_source(payload)["assets"]["lab::host"]["identity"]
    second = copy.deepcopy(first)
    second["vcenter_instance_uuid"] = "22222222-2222-4222-8222-222222222222"
    assert identity_comparison(first, first) == "same_provided_identity"
    assert identity_comparison(first, second) == "provided_identity_mismatch"
    assert identity_comparison(first, None) == "unknown"
