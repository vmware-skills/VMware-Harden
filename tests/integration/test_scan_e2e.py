"""End-to-end scan + report tests with mocked vCenter."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import typer

from vmware_harden.cli.runner import run_report, run_scan


# A fully-compliant host plus one violator
HOSTS = [
    {
        "id": "host-good",
        "name": "esx-good",
        "esxi_version": "8.0.2",
        "esxi_build": 99999999,
        "ntp_enabled": True,
        "ntp_servers": ["10.0.0.1"],
        "ntp_service_policy": "on",
        "lockdown_mode": "lockdownNormal",
        "syslog_remote_host": "syslog.lab",
        "persistent_logs": True,
        "audit_retention_days": 90,
        "mgmt_vmk_isolated": True,
        "vswitch_promiscuous_mode": "reject",
        "forged_transmits": "reject",
        "firewall_enabled": True,
        "ssh_running": False,
        "ad_joined": True,
        "lockdown_exceptions_count": 0,
        "root_ssh_key_auth": False,
        "vsan_enabled": False,
        "vsan_encryption_enabled": False,
        "encrypted_vmotion": "required",
        "dcui_timeout_seconds": 600,
        "shell_timeout_seconds": 900,
        "console_keyboard": "US Default",
    },
    {
        "id": "host-bad",
        "name": "esx-bad",
        "esxi_version": "8.0.2",
        "esxi_build": 1,                    # outdated → cis-esxi-2.2.1
        "ntp_enabled": False,          # → cis-esxi-2.1.1
        "ntp_servers": [],
        "ntp_service_policy": "on",
        "lockdown_mode": "lockdownNormal",
        "syslog_remote_host": "syslog.lab",
        "persistent_logs": True,
        "audit_retention_days": 90,
        "mgmt_vmk_isolated": True,
        "vswitch_promiscuous_mode": "reject",
        "forged_transmits": "reject",
        "firewall_enabled": True,
        "ssh_running": False,
        "ad_joined": True,
        "lockdown_exceptions_count": 0,
        "root_ssh_key_auth": False,
        "vsan_enabled": False,
        "vsan_encryption_enabled": False,
        "encrypted_vmotion": "required",
        "dcui_timeout_seconds": 600,
        "shell_timeout_seconds": 900,
        "console_keyboard": "US Default",
    },
]


@pytest.mark.integration
def test_scan_then_report_text(tmp_path: Path, capsys):
    db = str(tmp_path / "t.duckdb")
    with patch(
        "vmware_harden.collectors.hosts._fetch_hosts", return_value=HOSTS
    ):
        run_scan(target="lab", baseline="cis-vmware-esxi-8.0-subset", db=db)
    capsys.readouterr()  # flush scan output

    run_report(db=db, format="text")
    out = capsys.readouterr().out
    # Violator host appears
    assert "host-bad" in out
    # Specific rules fire
    assert "cis-esxi-2.2.1" in out  # build
    # Compliant host doesn't show as violator (text mode lists violators only)
    # Was `"host-good" not in out`. It now appears — under **Not evaluated**,
    # not among the violators. The fixture sets `ntp_service_policy`, while
    # cis-esxi-2.1.2 reads `ntp_service_policy_on`; with a collector now writing
    # that key the rule is live, and a host missing it is reported as unmeasured
    # rather than skipped. Asserting on the whole report conflated "is not a
    # violator" with "is not mentioned", so the section is now named.
    violators, _, _rest = out.partition("Not evaluated:")
    assert "host-good" not in violators, (
        f"a compliant host was listed as a violator:\n{violators}"
    )

    # This block used to assert the opposite, and its premise has been removed
    # rather than worked around: 2.1.1 was unevaluatable because "no collector
    # writes host.ntp_enabled", and now one does. So the rule is live, and
    # host-bad — which really has NTP off — fails it.
    #
    # The coverage report itself stays: it is still true that some rules cannot
    # be evaluated, and the value of stating so does not depend on which ones.
    violations_section, _, unevaluated_section = out.partition("Not evaluated:")
    assert "rules could not be evaluated" in out
    assert "cis-esxi-2.1.1" in violations_section, (
        "NTP is collected now, so this rule must be judged rather than skipped"
    )
    assert "host-bad" in violations_section
    assert "no collector writes host.ntp_enabled" not in out, (
        "the report still claims nothing writes ntp_enabled"
    )


@pytest.mark.integration
def test_scan_then_report_json(tmp_path: Path, capsys):
    db = str(tmp_path / "t.duckdb")
    with patch(
        "vmware_harden.collectors.hosts._fetch_hosts", return_value=HOSTS
    ):
        run_scan(target="lab", baseline="cis-vmware-esxi-8.0-subset", db=db)
    capsys.readouterr()

    run_report(db=db, format="json")
    payload = json.loads(capsys.readouterr().out)

    # An object, not a bare list: a script reading `[]` cannot tell "nothing was
    # wrong" from "almost nothing was checked".
    assert isinstance(payload, dict)
    # 4 -> 8 when the service/time/firewall collector landed: six attributes
    # moved from PENDING to ACTIVE and took their rules with them. The numbers
    # are pinned rather than computed so that a future change to coverage is a
    # deliberate edit here, not a silent drift — in either direction.
    # 8 -> 14 with collector batches B1-B3/B5 (2026-10-18); 14 -> 17 with the
    # three CIS rules re-specified as things vSphere answers (2026-10-20).
    assert payload["coverage"]["evaluated"] == 17
    assert payload["coverage"]["undetermined"] == 3
    assert (
        payload["coverage"]["evaluated"] + payload["coverage"]["undetermined"] == 20
    ), "coverage must account for every rule in the baseline"
    assert payload["coverage"]["complete"] is False

    violations = payload["violations"]
    assert len(violations) >= 1  # at least the build violation for host-bad
    rule_ids = {entry["rule"] for entry in violations}
    assert "cis-esxi-2.2.1" in rule_ids
    assert "cis-esxi-2.1.1" in rule_ids, (
        "NTP is collected now — host-bad has it off and must be reported"
    )
    # Each entry has the canonical fields
    for entry in violations:
        assert "rule" in entry
        assert "node" in entry
        assert "severity" in entry
        assert "evidence" in entry


@pytest.mark.integration
def test_scan_creates_db_directory(tmp_path: Path):
    """`db` path inside a non-existent directory should auto-create parents."""
    db = str(tmp_path / "deep" / "nested" / "twin.duckdb")
    with patch(
        "vmware_harden.collectors.hosts._fetch_hosts", return_value=HOSTS
    ):
        run_scan(target="lab", baseline="cis-vmware-esxi-8.0-subset", db=db)
    assert Path(db).exists()


@pytest.mark.integration
def test_scan_expands_user_home(tmp_path: Path, monkeypatch):
    """`~/...` should be expanded to the user home (or HOME override)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    db = "~/twin.duckdb"  # under monkeypatched home
    with patch(
        "vmware_harden.collectors.hosts._fetch_hosts", return_value=HOSTS
    ):
        run_scan(target="lab", baseline="cis-vmware-esxi-8.0-subset", db=db)
    assert (tmp_path / "twin.duckdb").exists()


@pytest.mark.integration
def test_scan_closes_twin_on_collector_error(tmp_path: Path):
    """run_scan must close Twin even when collector raises."""
    from vmware_harden.collectors.base import CollectorError

    db = str(tmp_path / "t.duckdb")
    bad = [{"name": "noid"}]  # missing 'id' triggers CollectorError
    with patch("vmware_harden.collectors.hosts._fetch_hosts", return_value=bad):
        with pytest.raises(CollectorError):
            run_scan(target="lab", baseline="cis-vmware-esxi-8.0-subset", db=db)

    # If Twin wasn't closed, a second connection would either fail
    # or see stale state; verify we can re-open the file cleanly.
    from vmware_harden.store.twin import Twin
    twin2 = Twin(Path(db))
    rows = twin2.conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()
    assert rows[0] == 1  # the failed scan still wrote a snapshot row
    twin2.close()


@pytest.mark.integration
def test_report_empty_twin_helpful_message(tmp_path: Path, capsys):
    """report against an empty Twin should guide the user, not show 'No violations'."""
    db = str(tmp_path / "empty.duckdb")
    run_report(db=db, format="text")
    out = capsys.readouterr().out
    assert "No scans yet" in out
    assert "vmware-harden scan" in out


@pytest.mark.integration
def test_scan_dispatches_multiple_collectors_for_dengbao(tmp_path: Path, capsys):
    """Scanning with the 等保 baseline (host+vm+datastore+dfw_rule) must invoke all 4 collectors."""
    db = str(tmp_path / "t.duckdb")

    one_host = [
        {"id": "h-1", "name": "esx", "ntp_enabled": True, "esxi_build": 99999999,
         "ntp_servers": ["10.0.0.1"], "ntp_service_policy": "on",
         "lockdown_mode": "lockdownNormal", "syslog_remote_host": "syslog.lab",
         "persistent_logs": True, "audit_retention_days": 200,
         "mgmt_vmk_isolated": True, "vswitch_promiscuous_mode": "reject",
         "forged_transmits": "reject", "firewall_enabled": True,
         "ssh_running": False, "ad_joined": True,
         "lockdown_exceptions_count": 0, "root_ssh_key_auth": False,
         "vsan_enabled": False, "vsan_encryption_enabled": False,
         "encrypted_vmotion": "required", "dcui_timeout_seconds": 600,
         "shell_timeout_seconds": 900, "console_keyboard": "US Default",
         "secure_boot_enabled": True, "host_tpm_attested": True,
         "tls_min_version": "1.2"},
    ]
    one_vm = [
        {"id": "vm-1", "name": "v", "host_id": "h-1", "tools_running": True,
         "secure_boot": True, "encryption_enabled": False, "tags": []},
    ]
    one_ds = [
        {"id": "ds-1", "name": "d", "type": "vmfs", "capacity_gb": 100,
         "free_gb": 50, "encryption_enabled": True, "ssd": True},
    ]
    one_dfw = {
        "sections": [{"id": "s-1", "name": "S"}],
        "rules": [{"id": "r-1", "name": "deny", "section_id": "s-1",
                   "action": "reject", "source": ["ANY"], "destination": ["ANY"],
                   "services": ["ANY"], "applied_to": [], "hit_count": 0,
                   "disabled": False}],
    }

    with patch("vmware_harden.collectors.hosts._fetch_hosts", return_value=one_host), \
         patch("vmware_harden.collectors.vms._fetch_vms", return_value=one_vm), \
         patch("vmware_harden.collectors.datastores._fetch_datastores",
               return_value=one_ds), \
         patch("vmware_harden.collectors.dfw._fetch_dfw", return_value=one_dfw):
        # progress= is what the CLI passes; run_scan says nothing without it
        # (the MCP caller's stdout is the JSON-RPC channel), and this test is
        # about the per-collector lines a CLI user sees.
        run_scan(
            target="lab",
            baseline="dengbao-2.0-level3-vmware",
            db=db,
            progress=typer.echo,
        )

    out = capsys.readouterr().out
    # All 4 collector summaries should appear
    assert "host" in out.lower()
    assert "vm" in out.lower()
    assert "datastore" in out.lower()
    assert ("dfw" in out.lower()) or ("dfw_rule" in out.lower())
