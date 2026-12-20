"""Security observations match typed facts, not suggestive message text."""

import copy

import pytest

from vmware_harden.event_observations import observe_security_events

START = "2026-12-20T11:00:00Z"
END = "2026-12-20T13:00:00Z"


def row(kind="esx.audit.ssh.enabled", event_id="1", **details):
    return {
        "event_id": event_id,
        "event_type": kind,
        "event_time_utc": "2026-12-20T12:00:00Z",
        "entity_ref": {"id": "host-1", "type": "vim.HostSystem"},
        "event_details": details,
    }


def report(rows, **kwargs):
    return observe_security_events(
        {"items": rows},
        source="monitor",
        target="lab",
        start=START,
        end=END,
        administrator_role_ids=[-1],
        **kwargs,
    )


@pytest.mark.parametrize(
    "kind,details,rule",
    [
        ("esx.audit.ssh.enabled", {}, "ssh_enabled"),
        ("esx.audit.lockdownmode.disabled", {}, "lockdown_disabled"),
        (
            "vim.event.PermissionAddedEvent",
            {"role_id": -1, "principal": "user"},
            "administrator_authorization",
        ),
        ("vim.event.BadUsernameSessionEvent", {"peer_ip": "192.0.2.10"}, "failed_login"),
    ],
)
def test_four_typed_observations(kind, details, rule):
    out = report([row(kind, **details)])
    assert out["observations"][0]["rule_id"] == rule
    assert out["observations"][0]["source_event_id"] == "1"
    assert out["history_coverage"] == "unknown"
    assert out["observations"][0]["security_conclusion"] == "unknown"


@pytest.mark.parametrize(
    "kind",
    [
        "esx.audit.ssh.disabled",
        "esx.audit.lockdownmode.enabled",
        "vim.event.PermissionRemovedEvent",
        "vim.event.UserLoginSessionEvent",
        "OtherEvent",
    ],
)
def test_reverse_and_unrelated_events_do_not_match_messages(kind):
    data = row(kind, role_id=-1)
    data["message"] = "esx.audit.ssh.enabled admin grant failed login"
    assert report([data])["observations"] == []


def test_known_duplicate_is_removed_and_conflicting_identity_is_unknown():
    first = row()
    out = report([first, copy.deepcopy(first)])
    assert len(out["observations"]) == 1
    assert out["duplicate_rows_removed"] == 1
    conflict = row("esx.audit.lockdownmode.disabled")
    out = report([first, conflict])
    assert out["observations"] == []
    assert any(g["code"] == "source_event_id_conflict" for g in out["gaps"])


def test_window_endpoints_and_outside_points():
    data = [row(event_id=str(i)) for i in range(3)]
    for event, value in zip(data, [START, END, "2026-12-20T13:00:01Z"]):
        event["event_time_utc"] = value
    out = report(data)
    assert len(out["observations"]) == 2
    assert out["outside_window_records"] == 1


def test_naive_time_and_missing_role_scope_stay_unknown():
    data = row()
    data["event_time_utc"] = "2026-12-20T12:00:00"
    assert report([data])["observations"] == []
    out = observe_security_events(
        {"items": [row("PermissionAddedEvent", role_id=-1)]},
        source="monitor",
        target="lab",
        start=START,
        end=END,
    )
    assert out["observations"] == []
    assert any(g["code"] == "administrator_role_scope_unknown" for g in out["gaps"])


def test_failed_login_template_uses_submission_fallback():
    out = report([row("BadUsernameSessionEvent")])
    assert "fetched_at" not in out["debug_evidence_args"]
    assert out["debug_evidence_args"]["source_skill"] == "vmware-harden"


def test_log_insight_explicit_field_mapping_and_incomplete_history():
    from datetime import datetime, timezone

    ms = int(datetime(2026, 12, 20, 12, tzinfo=timezone.utc).timestamp() * 1000)
    payload = {
        "complete": False,
        "events": [
            {
                "timestamp_ms": ms,
                "text": "ignored",
                "fields": {
                    "vc_type": "esx.audit.ssh.enabled",
                    "vc_key": "42",
                    "vc_object": "host-1",
                },
            }
        ],
    }
    out = observe_security_events(
        payload,
        source="log-insight",
        target="lab",
        start=START,
        end=END,
        field_map={"event_type": "vc_type", "event_id": "vc_key", "entity_id": "vc_object"},
    )
    assert out["observations"][0]["source_event_id"] == "42"
    assert out["observations"][0]["event_time_basis"] == "log_insight_timestamp_ms"
    assert out["history_coverage"] == "unknown"
    assert any(g["code"] == "source_result_incomplete" for g in out["gaps"])


def test_admin_role_name_alone_and_role_reduction_are_not_grants():
    assert report([row("PermissionAddedEvent", role_name="Admin")])["observations"] == []
    assert (
        report([row("PermissionUpdatedEvent", role_id=0, previous_role_id=-1)])["observations"]
        == []
    )
    assert (
        report(
            [
                row(
                    "PermissionUpdatedEvent",
                    role_id=-1,
                    previous_role_id=-1,
                    previous_propagate=True,
                    propagate=False,
                )
            ]
        )["observations"]
        == []
    )


def test_source_error_and_missing_identity_remain_explicit():
    out = observe_security_events(
        {"ok": False}, source="monitor", target="lab", start=START, end=END
    )
    assert out["observations"] == [] and out["gaps"][0]["code"] == "upstream_error"
    out = report([row(event_id=None)])
    assert out["observations"][0]["source_event_id"] is None
    assert any(g["code"] == "source_event_id_missing" for g in out["gaps"])


def test_event_type_is_not_cleaned_into_a_match():
    assert report([row("esx.audit.ssh.enabled\x1b")])["observations"] == []


def test_target_mismatch_is_rejected():
    with pytest.raises(ValueError, match="target"):
        observe_security_events(
            {"target": "other", "items": []}, source="monitor", target="lab", start=START, end=END
        )


def test_cli_emits_observations_and_hides_malformed_input(tmp_path):
    import json

    from typer.testing import CliRunner

    from vmware_harden.cli.report import app

    path = tmp_path / "events.json"
    path.write_text(json.dumps({"items": [row()]}), encoding="utf-8")
    args = [
        "security-events",
        str(path),
        "--source",
        "monitor",
        "--target",
        "lab",
        "--start",
        START,
        "--end",
        END,
    ]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["observations"][0]["rule_id"] == "ssh_enabled"
    path.write_text("private-invalid-input", encoding="utf-8")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert "private-invalid-input" not in result.output
    assert "Traceback" not in result.output


def test_explicit_unknown_clock_and_boolean_type_are_preserved():
    event = row()
    event["event_time_basis"] = "unknown"
    assert report([event])["observations"] == []
    out = report(
        [
            row(
                "PermissionUpdatedEvent",
                role_id=-1,
                previous_role_id=-1,
                previous_propagate="false",
                propagate="true",
                principal="user",
            )
        ]
    )
    assert out["observations"][0]["rule_id"] == "administrator_authorization"


def test_debug_event_carrier_uses_event_time_and_keeps_unknown_severity():
    out = report([row("BadUsernameSessionEvent")])
    assert out["events"][0]["time"] == out["observations"][0]["event_time_utc"]
    assert out["events"][0]["source"] == "vmware-harden"
    assert out["events"][0]["severity"] == "unknown"
    assert report([row(event_id=None)])["distinct_matching_events"] is None


def test_monitor_structured_target_matches_reported_name():
    payload = {"target": {"name": "lab", "type": "vcenter"}, "items": [row()]}
    out = observe_security_events(payload, source="monitor", target="lab", start=START, end=END)
    assert len(out["observations"]) == 1
    payload["target"]["name"] = "other"
    with pytest.raises(ValueError, match="target"):
        observe_security_events(payload, source="monitor", target="lab", start=START, end=END)


def test_authorization_preserves_user_versus_group_identity():
    out = report([row("PermissionAddedEvent", role_id=-1, principal="user", group=False)])
    assert out["observations"][0]["matched_fields"]["group"] is False
