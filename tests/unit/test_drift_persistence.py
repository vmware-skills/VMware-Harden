"""Persistence tests for the drift events a scan writes.

`persist_events` is the public write path `cli/runner.py` calls; the removed
`diff_snapshots(persist=True)` wrapper wrote the same table from the retired
pairwise engine.
"""
from pathlib import Path

import pytest

from vmware_harden.drift.diff import diff_since_prior, persist_events
from vmware_harden.store.twin import Twin


def _seed(twin: Twin, snap_id: str, node_id: str, state: dict, node_type: str = "host") -> None:
    """Seed a node the way a collector does: a `nodes` row AND a `node_state` row.

    Writing only `node_state` left the diff engine with node ids it could not
    type, and the engine carried an unconditional bypass for exactly that — a
    node of an uncollected type could slip past the type scoping in production
    to keep this fixture working (review, 2026-09-16).
    """
    twin.conn.execute(
        "INSERT INTO nodes (id, type, target, name, attrs) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET type = excluded.type",
        [node_id, node_type, "v.lab", node_id, "{}"],
    )
    twin.write_node_state(snap_id, node_id, state)


def _completed_snapshot(twin: Twin, nodes: dict[str, dict]) -> str:
    snap = twin.start_snapshot("v.lab")
    for node_id, state in nodes.items():
        _seed(twin, snap, node_id, state)
    twin.finish_snapshot(snap)
    return snap


@pytest.mark.unit
def test_diff_persist_writes_change_event_rows(tmp_path: Path):
    twin = Twin(tmp_path / "t.duckdb")
    _completed_snapshot(twin, {"h-1": {"ntp_enabled": True, "build": 1}})
    snap_b = _completed_snapshot(
        twin, {"h-1": {"ntp_enabled": False, "build": 1}, "h-2": {"ntp_enabled": True, "build": 1}}
    )

    events, _ = diff_since_prior(twin, snap_b)
    persist_events(twin, snap_b, events)
    assert len(events) >= 2  # config (ntp) + inventory (h-2 added)

    rows = twin.conn.execute(
        "SELECT snapshot_id, node_id, field, old_value, new_value "
        "FROM change_event WHERE snapshot_id = ? ORDER BY node_id, field",
        [snap_b],
    ).fetchall()
    assert len(rows) >= 2
    by_node = {(r[1], r[2]) for r in rows}
    assert ("h-1", "ntp_enabled") in by_node
    assert ("h-2", "_added") in by_node
    twin.close()


@pytest.mark.unit
def test_diff_persist_idempotent(tmp_path: Path):
    """Persisting the same events again doesn't duplicate rows for same snapshot."""
    twin = Twin(tmp_path / "t.duckdb")
    _completed_snapshot(twin, {"h-1": {"ntp_enabled": True}})
    snap_b = _completed_snapshot(twin, {"h-1": {"ntp_enabled": False}})

    events, _ = diff_since_prior(twin, snap_b)
    persist_events(twin, snap_b, events)
    persist_events(twin, snap_b, events)

    count = twin.conn.execute(
        "SELECT COUNT(*) FROM change_event WHERE snapshot_id = ?", [snap_b]
    ).fetchone()[0]
    assert count == 1  # not 2
    twin.close()


@pytest.mark.unit
def test_diff_alone_writes_nothing(tmp_path: Path):
    """`diff_since_prior` is pure; persistence is a separate, explicit call."""
    twin = Twin(tmp_path / "t.duckdb")
    _completed_snapshot(twin, {"h-1": {"x": 1}})
    snap_b = _completed_snapshot(twin, {"h-1": {"x": 2}})

    diff_since_prior(twin, snap_b)

    count = twin.conn.execute("SELECT COUNT(*) FROM change_event").fetchone()[0]
    assert count == 0
    twin.close()


@pytest.mark.unit
def test_persist_replaces_prior_rows_for_the_snapshot(tmp_path: Path):
    """A re-run replaces the snapshot's rows instead of merging stale ones."""
    twin = Twin(tmp_path / "t.duckdb")
    _completed_snapshot(twin, {"h-1": {"x": 1}})
    snap_b = _completed_snapshot(twin, {"h-1": {"x": 2}})

    twin.conn.execute(
        """INSERT INTO change_event (id, snapshot_id, node_id, field, old_value, new_value)
           VALUES ('stale', ?, 'h-1', 'stale_field', 'a', 'b')""",
        [snap_b],
    )
    events, _ = diff_since_prior(twin, snap_b)
    persist_events(twin, snap_b, events)

    fields = {
        r[0]
        for r in twin.conn.execute(
            "SELECT field FROM change_event WHERE snapshot_id = ?", [snap_b]
        ).fetchall()
    }
    assert "stale_field" not in fields
    assert fields == {e.field for e in events}
    twin.close()
