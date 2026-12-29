"""Serialized preflight/permission reports supply historical context, not live authority."""

import json
from datetime import datetime, timezone

from vmware_harden.security_context import context_reports

NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
SNAP = {
    "started_at_utc": "2026-12-28T10:00:00+00:00",
    "finished_at_utc": "2026-12-28T10:01:00+00:00",
}
REPORT = "11111111-1111-4111-8111-111111111111"


def test_deployment_checks_keep_historical_na_and_discard_service_flags_and_references():
    payload = {
        "schema_version": 1,
        "kind": "deployment_security_report",
        "report_id": REPORT,
        "generated_at_utc": "2026-12-28T10:00:30Z",
        "report_status": "unknown",
        "current_effective": "pass",
        "checks": [
            {
                "id": "tokens",
                "status": "not_applicable",
                "details": {"password": "PRIVATE-CONTEXT-SENTINEL"},
            }
        ],
        "references": {"runtime_evidence": "/private/DO-NOT-READ"},
        "identity": {"pid": 1, "verified": True},
    }
    value = context_reports([payload], target="lab", snapshot=SNAP, evaluated_at=NOW)[0]
    assert value["checks"][0]["historical_status"] == "not_applicable"
    assert value["current_effective"] == "unknown" and value["asset_association"] == "unknown"
    assert "PRIVATE-CONTEXT-SENTINEL" not in json.dumps(value)
    assert "DO-NOT-READ" not in json.dumps(value)


def permission():
    return {
        "schema_version": 1,
        "kind": "permission_exposure_report",
        "report_id": REPORT,
        "observed_at_utc": "2026-12-28T10:00:30Z",
        "binding": {
            "target": "lab",
            "vcenter_instance_uuid": REPORT,
            "entity": {"type": "HostSystem", "id": "host-42"},
            "subject_identity": {
                "scheme": "vcenter-uuid-userName-sha256-v1",
                "value": "a" * 64,
                "password": "PRIVATE-SUBJECT-SENTINEL",
            },
        },
        "effective_access": {"privileges": {"System.View": "granted_on_entity"}},
    }


def test_permission_projection_does_not_copy_unknown_subject_fields():
    value = context_reports([permission()], target="lab", snapshot=SNAP, evaluated_at=NOW)[0]
    assert value["current_effective"] == "unknown"
    assert "PRIVATE-SUBJECT-SENTINEL" not in json.dumps(value)
    assert value["historical_privileges"] == {"System.View": "granted_on_entity"}


def test_wrong_target_permission_never_supplies_asset_facts():
    payload = permission()
    payload["binding"]["target"] = "other"
    value = context_reports([payload], target="lab", snapshot=SNAP, evaluated_at=NOW)[0]
    assert value["status"] == "unknown" and value["reason_code"] == "context_target_mismatch"
    assert "historical_privileges" not in value


def test_malformed_kind_is_unknown_context_not_an_exception():
    value = context_reports(
        [{"schema_version": 1, "kind": []}], target="lab", snapshot=SNAP, evaluated_at=NOW
    )[0]
    assert value["status"] == "unknown"
