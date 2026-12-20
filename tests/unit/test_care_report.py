"""A missing risk is resolved only with the same rule and fresh measured evidence."""

from datetime import datetime, timezone

import pytest

from vmware_harden.care_report import care_report
from vmware_harden.store.twin import Twin


@pytest.fixture
def estate(tmp_path):
    t = Twin(tmp_path / "care.duckdb")
    for sid, start, finish in [
        ("a", "2026-12-01 00:00:00", "2026-12-01 00:01:00"),
        ("b", "2026-12-08 00:00:00", "2026-12-08 00:01:00"),
    ]:
        t.conn.execute(
            "INSERT INTO "
            "snapshots(id,target,scan_started_at,scan_finished_at,status) VALUES (?,?,?,?,?)",
            [sid, "lab", start, finish, "completed"],
        )
        t.conn.execute("UPDATE snapshots SET time_basis='utc_naive' WHERE id=?", [sid])
        t.record_collection(sid, ["host"], [], {"host": 1})
    t.conn.execute(
        "INSERT INTO nodes(id,type,target,name) VALUES ('stable-host','host','lab','same-name')"
    )
    for sid in ["a", "b"]:
        t.write_node_state(sid, "stable-host", {"ssh_enabled": sid == "a"})
    yield t
    t.close()


def report(t):
    return care_report(
        t,
        "a",
        "b",
        target="lab",
        asset_ids=["stable-host"],
        evaluated_at=datetime(2026, 12, 8, 0, 2, tzinfo=timezone.utc),
        max_age_hours=24,
    )


def test_same_asset_denominator_and_unknown_legacy_rules(estate):
    out = report(estate)
    assert out["coverage"]["current"]["denominator"] == 1
    assert sum(out["coverage"]["current"]["counts"].values()) == 1
    assert out["coverage"]["current"]["counts"]["unscanned"] == 1


def test_snapshot_target_mismatch_is_rejected(estate):
    estate.conn.execute("UPDATE snapshots SET target='other' WHERE id='b'")
    with pytest.raises(ValueError, match="target"):
        report(estate)


def test_overlapping_snapshot_time_is_rejected(estate):
    estate.conn.execute("UPDATE snapshots SET scan_finished_at='2026-12-08 00:00:30' WHERE id='a'")
    with pytest.raises(ValueError, match="time"):
        report(estate)


def record_rule(t, sid, *, fingerprint="same", judged=True, risk=False):
    import json

    meta = json.dumps(
        {
            "fact_kind": "baseline",
            "rule_fingerprint": fingerprint,
            "judged_node_ids": ["stable-host"] if judged else [],
        }
    )
    t.conn.execute(
        "INSERT INTO "
        "rule_outcome(id,snapshot_id,baseline_id,rule_id,outcome,comp"
        "arison_evidence) VALUES (?,?,?,?,?,?)",
        [sid + "-r", sid, "base", "ssh", "evaluated", meta],
    )
    if risk:
        t.conn.execute(
            "INSERT INTO "
            "violation(id,snapshot_id,baseline_id,rule_id,node_id,severit"
            "y,evidence) VALUES (?,?,?,?,?,?,?)",
            [sid + "-v", sid, "base", "ssh", "stable-host", "high", "{}"],
        )


@pytest.mark.parametrize(
    "old,new,expected",
    [(True, False, "resolved"), (False, True, "new"), (True, True, "persistent")],
)
def test_comparable_risk_changes(estate, old, new, expected):
    record_rule(estate, "a", risk=old)
    record_rule(estate, "b", risk=new)
    out = report(estate)
    assert out["changes"][0]["change"] == expected
    assert out["changes"][0]["facts"]["patch"]["status"] == "unknown"
    assert out["coverage"]["current"]["counts"]["fresh"] == 1


@pytest.mark.parametrize("change", ["rule", "gap", "asset", "expiry", "failed"])
def test_missing_risk_is_not_resolved_without_comparable_evidence(estate, change):
    record_rule(estate, "a", risk=True)
    record_rule(
        estate, "b", fingerprint="changed" if change == "rule" else "same", judged=change != "gap"
    )
    if change == "asset":
        estate.conn.execute("DELETE FROM node_state WHERE snapshot_id='b'")
    if change == "expiry":
        estate.conn.execute(
            "UPDATE snapshots SET scan_started_at='2026-12-06',scan_finis"
            "hed_at='2026-12-06 00:01:00' WHERE id='b'"
        )
    if change == "failed":
        estate.record_collection("b", [], [{"node_types": ["host"], "reason": "denied"}], {})
    out = report(estate)
    assert out["changes"][0]["change"] == "undetermined"
    assert sum(out["coverage"]["current"]["counts"].values()) == 1


def test_runner_records_rule_identity_and_measured_node_scope(estate):
    import json

    from vmware_harden.baselines.loader import load_builtin
    from vmware_harden.checks.runner import CheckRunner

    estate.conn.execute("UPDATE nodes SET attrs=?", [json.dumps({"esxi_build": 1})])
    CheckRunner(estate).run_baseline("a", load_builtin("cis-vmware-esxi-8.0-subset"))
    row = estate.conn.execute(
        "SELECT comparison_evidence FROM rule_outcome WHERE rule_id='cis-esxi-2.2.1'"
    ).fetchone()
    meta = json.loads(row[0])
    assert meta["judged_node_ids"] == ["stable-host"]
    assert len(meta["rule_fingerprint"]) == 64
    assert meta["fact_kind"] == "baseline"


def test_cli_reads_without_mutating_database(estate):
    import hashlib
    import json

    from typer.testing import CliRunner

    from vmware_harden.cli.report import app

    path = estate.db_path
    estate.close()
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    result = CliRunner().invoke(
        app,
        [
            "care",
            "--db",
            str(path),
            "--before",
            "a",
            "--after",
            "b",
            "--target",
            "lab",
            "--asset-id",
            "stable-host",
            "--evaluated-at",
            "2026-12-08T00:02:00Z",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["coverage"]["current"]["denominator"] == 1
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("mode", ["unmarked", "missing_column", "mixed"])
def test_unknown_time_basis_keeps_raw_values_and_prevents_resolution(estate, mode):
    record_rule(estate, "a", risk=True)
    record_rule(estate, "b")
    estate.conn.execute("UPDATE snapshots SET time_basis=NULL WHERE id='a'")
    if mode == "mixed":
        estate.finish_snapshot("a")
        assert (
            estate.conn.execute("SELECT time_basis FROM snapshots WHERE id='a'").fetchone()[0]
            is None
        )
    elif mode == "missing_column":
        estate.conn.execute("ALTER TABLE snapshots DROP COLUMN time_basis")
    out = report(estate)
    assert out["before"]["time_basis"] == "unknown"
    assert out["before"]["stored_started_at"] == "2026-12-01 00:00:00"
    assert out["coverage"]["previous"]["counts"]["time_unknown"] == 1
    assert out["changes"][0]["change"] == "undetermined"


def test_future_snapshot_is_rejected(estate):
    estate.conn.execute(
        "UPDATE snapshots SET scan_started_at='2026-12-09', scan_fini"
        "shed_at='2026-12-09 00:01:00' WHERE id='b'"
    )
    with pytest.raises(ValueError, match="time"):
        report(estate)


def test_fresh_asset_still_lists_independent_rule_gaps(estate):
    record_rule(estate, "a")
    record_rule(estate, "b")
    estate.conn.execute(
        "INSERT INTO rule_node_gap(id,snapshot_id,baseline_id,rule_id"
        ",node_id,missing_attributes) VALUES ('gap','b','base','other','stable-host','syslog')"
    )
    out = report(estate)
    assert out["coverage"]["current"]["counts"]["fresh"] == 1
    assert out["coverage"]["current"]["node_gaps"][0]["missing_attributes"] == "syslog"
