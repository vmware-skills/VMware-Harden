"""A remote error body must not decide how much context the agent has left.

`scan_target`'s `note` concatenated every collector-failure reason, the drift
scope and the coverage summary with no bound. A real scan produced 834
characters (BACKLOG, 2026-09-16 context budget), and the reason quotes the
remote's answer verbatim, so the remote controls the size. The fix keeps the
summary bounded and moves the complete reasons to the structured `uncollected`
list.

Offline: collectors are patched with synthetic failures; no lab target.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from vmware_harden.mcp import tools

HOSTS = [{"id": "host-1", "name": "esx-1", "ntp_enabled": True}]


def _reason(tag: str) -> str:
    # Under the sanitizer's 500-character cap, long enough that three of them
    # cannot fit in the old unbounded note.
    return RuntimeError(f"remote body {tag} " + "x" * 430 + f" TAIL-{tag}")


@pytest.mark.unit
def test_the_scan_note_is_bounded_and_full_reasons_stay_structured(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setattr(tools, "_DB_PATH", tmp_path / "t.duckdb", raising=False)
    with (
        patch("vmware_harden.collectors.hosts._fetch_hosts", return_value=HOSTS),
        patch(
            "vmware_harden.collectors.vms._fetch_vms",
            side_effect=_reason("vm"),
        ),
        patch(
            "vmware_harden.collectors.datastores._fetch_datastores",
            side_effect=_reason("datastore"),
        ),
        patch(
            "vmware_harden.collectors.dfw._fetch_dfw",
            side_effect=_reason("dfw"),
        ),
    ):
        result = tools.scan_target(target="lab", baseline="dengbao-2.0-level3-vmware")

    note = result["note"] or ""
    assert len(note) <= 600, f"note is {len(note)} chars: {note[:120]!r}..."
    assert "not collected" in note
    assert "not compliant" in note

    entries = {entry["collector"]: entry["reason"] for entry in result["uncollected"]}
    assert entries, "the structured gaps must survive the bounded summary"
    for tag in ("vm", "datastore", "dfw"):
        collector = {
            "vm": "VMCollector",
            "datastore": "DatastoreCollector",
            "dfw": "DFWCollector",
        }[tag]
        assert f"TAIL-{tag}" in entries[collector], (
            f"{collector}'s full reason was lost from the structured field"
        )
        assert f"TAIL-{tag}" not in note, "the bounded note leaked an unbounded reason"
