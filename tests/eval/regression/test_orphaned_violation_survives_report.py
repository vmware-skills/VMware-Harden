"""A finding outlives the node row it was recorded against.

`run_report` joined `violation` to `nodes` with an inner join, so a violation
whose node had been removed from the estate dropped out of the report entirely.
The estate then read as clean — the most dangerous direction for a compliance
tool to lose a row. The fix (7f231bf, v1.5.19) made it a LEFT JOIN with
`COALESCE(n.name, '[orphan]')`, so the finding survives with an explicit
"[orphan]" name instead of disappearing.

This eval is offline: it seeds a temporary DuckDB directly, with no collector,
network, vCenter or lab environment variable.
"""

import json
import uuid
from pathlib import Path

import pytest

from vmware_harden.cli.runner import run_report
from vmware_harden.store.twin import Twin


def _seed(tmp_path: Path) -> Path:
    db = tmp_path / "t.duckdb"
    twin = Twin(db)
    snap = twin.start_snapshot("v.lab")
    twin.conn.execute(
        "INSERT INTO nodes (id, type, target, name, attrs) "
        "VALUES ('v.lab:h-1', 'host', 'v.lab', 'esx-1', '{}')"
    )
    twin.conn.execute(
        """INSERT INTO violation
           (id, snapshot_id, baseline_id, rule_id, node_id, severity, evidence)
           VALUES (?, ?, 'cis-vmware-esxi-8.0-subset', 'cis-esxi-2.2.1', ?, 'high', '{}')""",
        [str(uuid.uuid4()), snap, "v.lab:h-1"],
    )
    twin.finish_snapshot(snap)
    twin.close()
    return db


@pytest.mark.unit
def test_json_report_keeps_a_violation_whose_node_is_gone(tmp_path: Path, capsys):
    db = _seed(tmp_path)
    # The node was removed after the scan recorded the finding against it.
    twin = Twin(db)
    twin.conn.execute("DELETE FROM nodes WHERE id = 'v.lab:h-1'")
    twin.close()

    run_report(db=str(db), format="json")
    payload = json.loads(capsys.readouterr().out)

    assert len(payload["violations"]) == 1, (
        "the finding vanished with the node row; an inner join would do this"
    )
    violation = payload["violations"][0]
    assert violation["rule"] == "cis-esxi-2.2.1"
    assert violation["node"] == "v.lab:h-1"
    assert violation["name"] == "[orphan]"


@pytest.mark.unit
def test_text_report_names_the_orphan_instead_of_hiding_it(tmp_path: Path, capsys):
    db = _seed(tmp_path)
    twin = Twin(db)
    twin.conn.execute("DELETE FROM nodes WHERE id = 'v.lab:h-1'")
    twin.close()

    run_report(db=str(db), format="text")
    out = capsys.readouterr().out

    assert "cis-esxi-2.2.1" in out
    assert "[orphan]" in out
