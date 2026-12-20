"""Snapshot time storage has one UTC basis in every DuckDB session timezone."""

from datetime import datetime, timezone

import pytest

from vmware_harden.store import twin as module
from vmware_harden.store.twin import Twin


@pytest.mark.parametrize("zone", ["UTC", "Asia/Shanghai", "America/New_York"])
def test_snapshot_timestamps_are_naive_utc(tmp_path, monkeypatch, zone):
    instant = datetime(2026, 7, 1, 12, 30, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return instant

    monkeypatch.setattr(module, "datetime", Clock)
    t = Twin(tmp_path / "utc.duckdb")
    t.conn.execute("SET TimeZone=?", [zone])
    sid = t.start_snapshot("lab")
    t.finish_snapshot(sid)
    row = t.conn.execute(
        "SELECT scan_started_at,scan_finished_at FROM snapshots WHERE id=?", [sid]
    ).fetchone()
    assert row == (instant.replace(tzinfo=None), instant.replace(tzinfo=None))
    assert (
        t.conn.execute("SELECT time_basis FROM snapshots WHERE id=?", [sid]).fetchone()[0]
        == "utc_naive"
    )
    t.close()
