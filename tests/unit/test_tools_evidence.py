"""Raw Tools evidence and snapshot-local report projections; no backend."""

import csv
import io
import json
from unittest.mock import patch

import pytest

from vmware_harden.collectors.vms import VMCollector, _shape_vm, _vm_tools_attrs
from vmware_harden.component_evidence import tools_for_node
from vmware_harden.store.twin import Twin


@pytest.mark.parametrize("raw", ["12389", "12.5.5", "12.4.10", None, 12389, "0", "x" * 129])
def test_raw_version_is_never_a_verified_release(raw):
    result = _vm_tools_attrs(
        {
            "guest.toolsVersion": raw,
            "guest.toolsRunningStatus": "guestToolsRunning",
            "guest.guestId": "windows9Server64Guest",
            "runtime.connectionState": "connected",
        }
    )["tools_evidence"]
    assert result["current_verdict"] == "unknown"
    assert result["release_version"] is None
    assert result["platform"] is None and result["architecture"] is None
    assert result["source_observed_at"] is None
    assert result["raw_version"] == (raw if isinstance(raw, str) and len(raw) <= 128 else None)


def test_disconnected_and_stopped_tools_preserve_gaps():
    e = _vm_tools_attrs(
        {
            "runtime.connectionState": "disconnected",
            "guest.toolsVersion": "0",
            "guest.toolsRunningStatus": "guestToolsNotRunning",
        }
    )["tools_evidence"]
    assert any("cached" in reason for reason in e["unknown_reasons"])
    assert any("sentinel" in reason for reason in e["unknown_reasons"])
    assert any("not running" in reason for reason in e["unknown_reasons"])
    assert e["current_verdict"] == "unknown"


def test_second_pass_gap_does_not_drop_inventory_or_guess_version():
    result = _shape_vm({"uuid": "u", "name": "vm", "tools_status": "toolsOk"})
    assert result["name"] == "vm"
    evidence = result["tools_evidence"]
    assert evidence["raw_version"] is None
    assert evidence["current_verdict"] == "unknown"
    # Nothing was observed, so claiming "vSphere GuestInfo" would be a provenance
    # lie: this is the second pass failing, not a read that found empty fields.
    assert evidence["source"] is None
    assert any("second security pass" in reason for reason in evidence["unknown_reasons"])


@pytest.mark.parametrize("raw", ["N/A", "unknown"])
def test_sentinel_versions_are_kept_raw_but_flagged(raw):
    e = _vm_tools_attrs(
        {
            "runtime.connectionState": "connected",
            "guest.toolsVersion": raw,
            "guest.toolsRunningStatus": "guestToolsRunning",
        }
    )["tools_evidence"]
    # The sentinel is what vSphere reported, so it stays visible as evidence;
    # it is flagged as unusable and never becomes a release mapping.
    assert e["raw_version"] == raw
    assert e["release_version"] is None
    assert any("sentinel" in reason for reason in e["unknown_reasons"])


def test_blank_version_is_unavailable_not_observed():
    e = _vm_tools_attrs(
        {
            "runtime.connectionState": "connected",
            "guest.toolsVersion": "   ",
            "guest.toolsRunningStatus": "guestToolsRunning",
        }
    )["tools_evidence"]
    assert e["raw_version"] is None
    assert any("unavailable or sentinel" in reason for reason in e["unknown_reasons"])


def test_fetch_security_keeps_evidence_for_a_disconnected_vm(monkeypatch):
    import sys
    from types import ModuleType, SimpleNamespace

    from vmware_harden.collectors import vms

    fake = ModuleType("vmware_aiops.ops.inventory")
    fake.vim = SimpleNamespace(Datastore="datastore", VirtualMachine="vm")

    def collect(si, kinds, paths):
        if kinds == ["datastore"]:
            return []
        return [
            (
                object(),
                {
                    "config.uuid": "u",
                    "runtime.connectionState": "disconnected",
                    "guest.toolsVersion": "0",
                    "guest.toolsRunningStatus": "guestToolsNotRunning",
                },
            )
        ]

    fake._collect = collect
    monkeypatch.setitem(sys.modules, "vmware_aiops.ops.inventory", fake)
    got = vms._fetch_vm_security(None)
    evidence = got["u"]["tools_evidence"]
    assert evidence["source"] == "vSphere GuestInfo"
    assert evidence["current_verdict"] == "unknown"
    reasons = evidence["unknown_reasons"]
    assert any("cached" in reason for reason in reasons)
    assert any("sentinel" in reason for reason in reasons)
    assert any("not running" in reason for reason in reasons)


def seed(tmp_path):
    db = tmp_path / "t.duckdb"
    twin = Twin(db)
    try:
        snap = twin.start_snapshot("synthetic-target")
        vm = _shape_vm(
            {"uuid": "u", "name": "vm"},
            _vm_tools_attrs(
                {
                    "runtime.connectionState": "connected",
                    "guest.toolsVersion": "12389",
                    "guest.toolsRunningStatus": "guestToolsRunning",
                    "guest.guestId": "linuxGuest",
                }
            ),
        )
        with patch("vmware_harden.collectors.vms._fetch_vms", return_value=[vm]):
            VMCollector(twin).collect(snap, "synthetic-target")
        # Same node's mutable inventory has since changed; never use it for this snapshot.
        twin.conn.execute(
            "UPDATE nodes SET attrs = ?", [json.dumps({"tools_evidence": {"raw_version": "NEW"}})]
        )
        twin.conn.execute(
            "INSERT INTO violation (id,snapshot_id,baseline_id,rule_id,node_id,severity,evidence) "
            "VALUES ('v',?,'baseline','rule','synthetic-target:u','high','{}')",
            [snap],
        )
        twin.finish_snapshot(snap)
    finally:
        twin.close()
    return db, snap


def test_snapshot_identity_and_unknown_are_not_mutable_inventory(tmp_path):
    db, snap = seed(tmp_path)
    twin = Twin(db)
    try:
        got = tools_for_node(twin, snap, "synthetic-target:u")
        assert got["raw_version"] == "12389"
        assert got["target"] == "synthetic-target" and got["snapshot_id"] == snap
        assert got["collection_completed_at"] and got["source_observed_at"] is None
        assert got["current_verdict"] == "unknown"
        assert tools_for_node(twin, "missing-snapshot", "synthetic-target:u") is None
        assert tools_for_node(twin, snap, "other-target:u") is None
        twin.conn.execute("UPDATE node_state SET state_json='{}'")
        assert (
            "not collected"
            in tools_for_node(twin, snap, "synthetic-target:u")["unknown_reasons"][0]
        )
    finally:
        twin.close()


def test_cli_and_mcp_depths_keep_same_raw_snapshot_evidence(tmp_path, capsys, monkeypatch):
    from vmware_harden.cli.runner import run_report
    from vmware_harden.mcp import tools

    db, snap = seed(tmp_path)
    monkeypatch.setattr(tools, "_DB_PATH", db)
    run_report(db=str(db), format="json")
    expected = json.loads(capsys.readouterr().out)["violations"][0]["component_evidence"]
    run_report(db=str(db), format="csv")
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    actual = next(r for r in rows if r["rule"] == "rule")
    assert json.loads(actual["component_evidence"]) == expected
    run_report(db=str(db), format="text")
    assert '"raw_version": "12389"' in capsys.readouterr().out
    for depth in ("summary", "standard", "full"):
        out = tools.list_violations(depth=depth)
        assert out["violations"][0]["component_evidence"] == expected
    assert expected["snapshot_id"] == snap and expected["current_verdict"] == "unknown"


def test_tools_fields_share_the_existing_vm_batch(monkeypatch):
    import sys
    from types import ModuleType, SimpleNamespace

    from vmware_harden.collectors import vms

    calls = []
    fake = ModuleType("vmware_aiops.ops.inventory")
    fake.vim = SimpleNamespace(Datastore="datastore", VirtualMachine="vm")

    def collect(si, kinds, paths):
        calls.append((kinds, paths))
        if kinds == ["datastore"]:
            return []
        return [
            (
                object(),
                {
                    "config.uuid": "u",
                    "runtime.connectionState": "connected",
                    "guest.toolsVersion": "12389",
                    "guest.toolsRunningStatus": "guestToolsRunning",
                    "guest.guestId": "linuxGuest",
                },
            )
        ]

    fake._collect = collect
    monkeypatch.setitem(sys.modules, "vmware_aiops.ops.inventory", fake)
    got = vms._fetch_vm_security(None)
    assert len(calls) == 2  # Existing datastore and VM passes only.
    assert {"guest.toolsVersion", "guest.toolsRunningStatus", "guest.guestId"} <= set(calls[1][1])
    assert got["u"]["tools_evidence"]["raw_version"] == "12389"
    assert got["u"]["tools_evidence"]["platform"] is None


def test_projection_keeps_the_honest_shape(tmp_path):
    """The projection itself, not just the collector, must keep every refusal.

    Each of these can be changed to a plausible-looking value without any
    collector test going red: a mapping, an "ok" health, or dropping the stored
    gaps would all still pass the older assertions.
    """
    db, snap = seed(tmp_path)
    twin = Twin(db)
    try:
        got = tools_for_node(twin, snap, "synthetic-target:u")
        assert got["source"] == "vSphere GuestInfo"
        assert got["running_status"] == "guestToolsRunning"
        assert got["guest_id"] == "linuxGuest"
        assert got["source_health"] == "unknown"
        assert got["release_version"] is None
        assert got["platform"] is None
        assert got["architecture"] is None
        assert got["source_observed_at"] is None
        assert got["current_verdict"] == "unknown"
        reasons = got["unknown_reasons"]
        assert sum("mapping" in reason for reason in reasons) == 1
        assert sum("observation time" in reason for reason in reasons) == 1
        assert len(reasons) == len(set(reasons))
        # The scan's finish time is derived from the snapshots table; it is not
        # a guest observation time and must never fill source_observed_at.
        assert got["collection_completed_at"]
    finally:
        twin.close()


def test_host_nodes_do_not_get_vm_tools_evidence(tmp_path):
    """A host row can carry node_state; the VM-only filter must still apply."""
    from datetime import datetime, timezone

    twin = Twin(tmp_path / "h.duckdb")
    try:
        snap = twin.start_snapshot("synthetic-target")
        twin.conn.execute(
            "INSERT INTO nodes (id,type,target,name,attrs,last_seen_at) "
            "VALUES ('synthetic-target:esx-01','host','synthetic-target','esx-01','{}',?)",
            [datetime.now(timezone.utc)],
        )
        twin.write_node_states(
            snap,
            [("synthetic-target:esx-01", {"tools_evidence": {"raw_version": "12389"}})],
        )
        twin.finish_snapshot(snap)
        assert tools_for_node(twin, snap, "synthetic-target:esx-01") is None
    finally:
        twin.close()


def test_repeated_identical_collection_creates_no_drift(tmp_path):
    """Two scans of the same VM must not report config drift.

    Regression: storing snapshot_id/collection_completed_at inside
    tools_evidence made every VM differ from itself on every scan.
    """
    from vmware_harden.drift.diff import diff_since_prior

    vm = _shape_vm(
        {"uuid": "u", "name": "vm"},
        _vm_tools_attrs(
            {
                "runtime.connectionState": "connected",
                "guest.toolsVersion": "12389",
                "guest.toolsRunningStatus": "guestToolsRunning",
            }
        ),
    )
    twin = Twin(tmp_path / "drift.duckdb")
    try:
        for _ in range(2):
            snap = twin.start_snapshot("synthetic-target")
            with patch("vmware_harden.collectors.vms._fetch_vms", return_value=[vm]):
                VMCollector(twin).collect(snap, "synthetic-target")
            twin.finish_snapshot(snap)
        events, _ = diff_since_prior(twin, snap)
        assert events == [], [str(event) for event in events]
    finally:
        twin.close()


def test_report_preserves_unobserved_source(tmp_path):
    db, snap = seed(tmp_path)
    from contextlib import closing
    with closing(Twin(db)) as twin:
        state = {"tools_evidence": _vm_tools_attrs({})["tools_evidence"]}
        twin.conn.execute("UPDATE node_state SET state_json = ?", [json.dumps(state)])
        got = tools_for_node(twin, snap, "synthetic-target:u")
        assert got["source"] is None
        assert got["current_verdict"] == "unknown"


def test_report_attaches_catalog_without_promoting_raw_guest_facts(tmp_path):
    db, snap = seed(tmp_path)
    twin = Twin(db)
    try:
        got = tools_for_node(twin, snap, 'synthetic-target:u')
        assert got['mapping']['release']['release_version'] == '12.3.5'
        assert got['mapping']['applicability'] == 'unknown'
        assert got['release_version'] is None and got['architecture'] is None
        assert got['platform'] is None and got['current_verdict'] == 'unknown'
        twin.conn.execute("UPDATE node_state SET state_json='{}'")
        assert tools_for_node(twin, snap, 'synthetic-target:u')['mapping']['status'] == 'unmapped'
    finally:
        twin.close()
