"""Text grouping preserves every distinct posture and its violation mapping."""

import json

from vmware_harden.cli.runner import run_report
from vmware_harden.store.twin import Twin


def seed(tmp_path, nodes):
    db = tmp_path / "report.duckdb"
    twin = Twin(db)
    snapshot = twin.start_snapshot("lab")
    for i, node in enumerate(nodes):
        twin.conn.execute(
            "INSERT INTO violation "
            "(id,snapshot_id,baseline_id,rule_id,node_id,severity,evidence) "
            "VALUES (?,?,?,?,?,?,?)",
            [str(i), snapshot, "test", "rule-" + str(i), node, "high", "{}"],
        )
    twin.finish_snapshot(snapshot)
    twin.close()
    return str(db)


def test_duplicate_and_distinct_postures_have_lossless_references(tmp_path, capsys):
    db = seed(tmp_path, ["same", "same", "different"])
    run_report(db, format="json")
    before = json.loads(capsys.readouterr().out)
    run_report(db)
    text = capsys.readouterr().out
    assert text.count("Security posture: P001") == 2
    assert text.count("Security posture: P002") == 1
    groups = {}
    for line in text.splitlines():
        if line.startswith("  P") and ": {" in line:
            label, value = line.strip().split(": ", 1)
            groups[label] = json.loads(value)
    assert groups == {
        "P001": before["violations"][0]["security_posture"],
        "P002": before["violations"][2]["security_posture"],
    }
    assert before["violations"][1]["security_posture"] == groups["P001"]
    run_report(db, format="json")
    assert json.loads(capsys.readouterr().out) == before


def test_empty_report_has_no_dangling_posture_references(tmp_path, capsys):
    db = seed(tmp_path, [])
    run_report(db)
    text = capsys.readouterr().out
    assert "Security posture:" in text
    assert "Security posture details" not in text
    assert "Security posture: P001" not in text
