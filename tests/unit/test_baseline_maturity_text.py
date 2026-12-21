"""Baseline maturity labels name the definition source without relabelling history."""

from unittest.mock import patch

import pytest

from tests.unit.test_report_posture_groups import seed
from vmware_harden.cli.runner import run_report, run_scan


@pytest.mark.parametrize(
    "baseline,status,authoritative",
    [
        ("vsphere-stig-v9-subset", "experimental-collector-pending", "false"),
        ("cis-vmware-esxi-8.0-subset", "production-ready", "true"),
    ],
)
def test_scan_labels_actual_definition_and_report_labels_current_source(
    tmp_path, capsys, baseline, status, authoritative
):
    messages = []
    db = str(tmp_path / "scan.duckdb")
    with patch(
        "vmware_harden.collectors.hosts._fetch_hosts",
        return_value=[{"id": "host-1", "name": "lab-host"}],
    ):
        run_scan(target="lab", baseline=baseline, db=db, progress=messages.append)
    output = "\n".join(messages)
    assert f"status={status}" in output and f"authoritative={authoritative}" in output
    run_report(db)
    report = capsys.readouterr().out
    assert "Historical scan maturity: not recorded" in report
    assert "Baseline current definition:" in report
    assert f"status={status}" in report and f"authoritative={authoritative}" in report


def test_missing_custom_definition_is_unknown(tmp_path, capsys):
    db = seed(tmp_path, ["host-1"])
    run_report(db)
    text = capsys.readouterr().out
    assert "Baseline current definition: test; status=unknown; authoritative=unknown" in text
    assert "Historical scan maturity: not recorded" in text


def test_legacy_empty_snapshot_has_unknown_definition(tmp_path, capsys):
    db = seed(tmp_path, [])
    run_report(db)
    text = capsys.readouterr().out
    assert "Baseline current definition: unknown" in text
    assert "Historical scan maturity: not recorded" in text
