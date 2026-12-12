"""Unverified draft skeletons from KEV rows the catalog does not carry."""

import json

from typer.testing import CliRunner

from vmware_harden.advisories import catalog as catalog_mod
from vmware_harden.advisories.catalog import load_catalog
from vmware_harden.advisories.draft import (
    SOURCE_PLACEHOLDER,
    draft_entries,
    load_cached_kev,
)
from vmware_harden.advisories.refresh import RefreshError
from vmware_harden.cli.main import app

_KEV = {
    "fetched_at": "2026-10-19T00:00:00+00:00",
    "catalog_as_of": "2026-10-19",
    "kev": {
        "catalog_version": "2026.10.20",
        "cves": ["CVE-2026-99999", "CVE-2022-22965", "CVE-2020-3950"],
        "vmware": [
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "Broadcom",
                "product": "VMware ESXi",
                "dateAdded": "2026-10-20",
            },
            {
                "cveID": "CVE-2022-22965",
                "vendorProject": "VMware",
                "product": "Spring Framework",
                "dateAdded": "2022-04-04",
            },
            {
                "cveID": "CVE-2020-3950",
                "vendorProject": "VMware",
                "product": "Multiple Products",
                "dateAdded": "2021-11-03",
            },
        ],
    },
}


def _write_cache(tmp_path):
    path = tmp_path / "advisories-cache.json"
    path.write_text(json.dumps(_KEV), encoding="utf-8")
    return path


def test_drafts_only_list_uncatalogued_in_scope_kev_rows_and_invent_no_fix(tmp_path, monkeypatch):
    path = _write_cache(tmp_path)
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    catalog_mod.reset_cache()
    try:
        cat = load_catalog()
        drafts = draft_entries(cat, load_cached_kev(path).rows)
    finally:
        catalog_mod.reset_cache()

    # Spring is a VMware product this catalog does not judge; the ambiguous
    # "Multiple Products" row stays, exactly as the refresh reports it.
    assert [d["cve"] for d in drafts] == ["CVE-2026-99999", "CVE-2020-3950"]
    for draft in drafts:
        assert draft["status"] == "unverified"
        assert draft["verified"] is False
        assert draft["kev"] is True
        assert draft["cvss"] is None
        assert draft["fixed"] == []
        assert draft["affected"] == []
        assert draft["response_matrix"] is None
        assert draft["source_url"] == SOURCE_PLACEHOLDER
        assert "Unverified" in draft["warning"]


def test_a_draft_is_never_merged_into_the_catalog(tmp_path, monkeypatch):
    path = _write_cache(tmp_path)
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    catalog_mod.reset_cache()
    try:
        cat = load_catalog()
        drafts = draft_entries(cat, load_cached_kev(path).rows)
        catalogued = {c.id for a in cat.advisories for c in a.cves}
    finally:
        catalog_mod.reset_cache()

    assert drafts
    assert all(d["cve"] not in catalogued for d in drafts)


def test_cli_drafts_prints_unverified_skeletons_from_the_local_cache(tmp_path, monkeypatch):
    path = _write_cache(tmp_path)
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    catalog_mod.reset_cache()
    try:
        result = CliRunner().invoke(app, ["advisories", "drafts"])
    finally:
        catalog_mod.reset_cache()

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "unverified"
    assert payload["count"] == 2
    assert payload["catalog_cache_health"] == "ok"
    assert payload["kev_catalog_version"] == "2026.10.20"
    assert all(d["status"] == "unverified" and d["fixed"] == [] for d in payload["drafts"])


def test_cli_drafts_without_a_cache_fails_instead_of_claiming_no_new_cves(tmp_path, monkeypatch):
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: tmp_path / "absent.json")
    catalog_mod.reset_cache()
    result = CliRunner().invoke(app, ["advisories", "drafts"])
    assert result.exit_code == 1
    assert "No usable refresh cache" in result.output
    assert "advisories update" in result.output


def test_cli_drafts_refuses_a_malformed_cache(tmp_path, monkeypatch):
    path = tmp_path / "c.json"
    path.write_text(
        json.dumps({"kev": {"catalog_version": "v", "cves": [], "vmware": "not-a-list"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    catalog_mod.reset_cache()
    result = CliRunner().invoke(app, ["advisories", "drafts"])
    assert result.exit_code == 1
    assert "No usable refresh cache" in result.output


class _FailingHttp:
    def __call__(self, url: str) -> bytes:
        raise RefreshError("HTTP 503 from the KEV feed")


def test_a_failed_refresh_keeps_old_cache_and_marks_cache_health_failed(tmp_path, monkeypatch):
    from vmware_harden.cli import advisories as adv_cli

    path = _write_cache(tmp_path)
    old = path.read_text(encoding="utf-8")
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    monkeypatch.setattr(adv_cli, "_http_get", _FailingHttp())
    catalog_mod.reset_cache()
    try:
        result = CliRunner().invoke(app, ["advisories", "update"])
        assert result.exit_code == 1, result.output
        assert path.read_text(encoding="utf-8") == old
        assert (tmp_path / "advisories-refresh-status.json").exists()
        failed = load_catalog()
        assert failed.cache_health == "failed"
        assert failed.kev_catalog_version == "2026.10.20"
    finally:
        catalog_mod.reset_cache()


def test_drafts_expose_refresh_failure_while_keeping_the_old_cache(tmp_path, monkeypatch):
    path = _write_cache(tmp_path)
    (tmp_path / "advisories-refresh-status.json").write_text(
        json.dumps({"status": "failed"}), encoding="utf-8"
    )
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    catalog_mod.reset_cache()
    try:
        result = CliRunner().invoke(app, ["advisories", "drafts"])
    finally:
        catalog_mod.reset_cache()

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["catalog_cache_health"] == "failed"
    assert payload["count"] == 2


class _EmptyKevHttp:
    def __call__(self, url: str) -> bytes:
        return json.dumps(
            {
                "catalogVersion": "2026.12.12",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-99999",
                        "vendorProject": "Broadcom",
                        "product": "VMware ESXi",
                        "dateAdded": "2026-10-20",
                    }
                ],
            }
        ).encode()


def test_a_successful_refresh_clears_the_failure_status(tmp_path, monkeypatch):
    from vmware_harden.cli import advisories as adv_cli

    path = _write_cache(tmp_path)
    (tmp_path / "advisories-refresh-status.json").write_text(
        json.dumps({"status": "failed"}), encoding="utf-8"
    )
    monkeypatch.setattr(catalog_mod, "cache_path", lambda: path)
    monkeypatch.setattr(adv_cli, "_http_get", _EmptyKevHttp())
    monkeypatch.setattr(adv_cli, "_sleep", lambda seconds: None)
    catalog_mod.reset_cache()
    try:
        result = CliRunner().invoke(app, ["advisories", "update"])
        assert result.exit_code == 0, result.output
        assert not (tmp_path / "advisories-refresh-status.json").exists()
        assert load_catalog().cache_health == "ok"
    finally:
        catalog_mod.reset_cache()
