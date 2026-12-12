import json
from datetime import date

import pytest

from vmware_harden.advisories.catalog import load_shipped_catalog
from vmware_harden.posture import catalog_coverage, four_facts


def proof(status, **kw):
    return {
        "status": status,
        "verified": True,
        "source": "synthetic fixture",
        "observed_at": "2026-10-19T00:00:00Z",
        "source_health": "ok",
        **kw,
    }


@pytest.mark.parametrize("depth", ["summary", "standard", "full"])
def test_independent_facts_and_task_insufficiency(depth):
    cat = load_shipped_catalog()
    cov = catalog_coverage(cat, evaluated_on=cat.as_of)
    result = four_facts(
        "affected",
        cov,
        source="fixture",
        observed_at="2026-10-19T00:00:00Z",
        exposure_source_health="ok",
        mitigation=proof("effective"),
        baseline=proof("pass"),
        patch=proof("running_fixed", task_success=True),
        depth=depth,
    )
    assert [
        result["facts"][k]["status"] for k in ["exposure", "mitigation", "patch", "baseline"]
    ] == ["affected", "effective", "unknown", "pass"]
    pending = four_facts(
        "affected",
        cov,
        patch=proof("applied_pending_restart", applied=True, old_processes_running=True),
    )
    assert pending["facts"]["patch"]["status"] == "applied_pending_restart"


def test_stale_does_not_hide_historical_or_invent_zero():
    cat = load_shipped_catalog()
    cov = catalog_coverage(cat, evaluated_on=date(2026, 12, 1))
    r = four_facts("fixed", cov)
    assert r["facts"]["exposure"]["status"] == "unknown"
    assert r["facts"]["exposure"]["historical_catalog_verdict"] == "fixed"
    assert cov["catalog_as_of"] == "2026-12-12"
    assert cov["uncovered_count"] is None and cov["uncovered"]


def test_failed_cache_preserves_catalog(tmp_path, monkeypatch):
    from vmware_harden.advisories import catalog as mod

    path = tmp_path / "cache.json"
    path.write_text("{bad", encoding="utf-8")
    monkeypatch.setattr(mod, "cache_path", lambda: path)
    mod.reset_cache()
    old = mod.load_shipped_catalog()
    failed = mod.load_catalog()
    assert failed.advisories == old.advisories and failed.as_of == old.as_of
    assert catalog_coverage(failed)["source_health"] == "failed"
    assert path.read_text(encoding="utf-8") == "{bad"


def test_failed_refresh_status_survives_reader(tmp_path, monkeypatch):
    from vmware_harden.advisories import catalog as mod

    monkeypatch.setattr(mod, "cache_path", lambda: tmp_path / "cache.json")
    (tmp_path / "advisories-refresh-status.json").write_text(
        json.dumps({"status": "failed"}), encoding="utf-8"
    )
    mod.reset_cache()
    assert mod.load_catalog().cache_health == "failed"


@pytest.mark.parametrize("filename", ["cache.json", "advisories-refresh-status.json"])
def test_catalog_survives_inaccessible_refresh_file(tmp_path, monkeypatch, filename):
    from pathlib import Path

    from vmware_harden.advisories import catalog as mod

    cache = tmp_path / "cache.json"
    expected = mod.load_shipped_catalog()
    monkeypatch.setattr(mod, "cache_path", lambda: cache)
    mod.reset_cache()
    assert mod.load_catalog().cache_health == "not_loaded"

    inaccessible = tmp_path / filename
    original_stat = Path.stat

    def stat(path, *args, **kwargs):
        if path == inaccessible:
            raise PermissionError("sensitive test detail")
        return original_stat(path, *args, **kwargs)

    with monkeypatch.context() as scope:
        scope.setattr(Path, "stat", stat)
        actual = mod.load_catalog()
    assert actual.cache_health == "failed"
    assert "sensitive test detail" not in actual.cache_reason
    assert actual.advisories == expected.advisories
    assert actual.as_of == expected.as_of
    assert not cache.exists()


@pytest.mark.parametrize("when", [None, "unknown", "not-a-time"])
def test_exposure_missing_provenance_never_fixed(when):
    cat = load_shipped_catalog()
    cov = catalog_coverage(cat, evaluated_on=cat.as_of)
    r = four_facts("fixed", cov, source="fixture", observed_at=when)
    assert r["facts"]["exposure"]["status"] == "unknown"
    assert r["facts"]["exposure"]["historical_catalog_verdict"] == "fixed"
