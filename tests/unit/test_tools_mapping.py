"""Source-bound catalog joins never become observed guest facts or CVE verdicts."""

import pytest

from vmware_harden.tools_mapping import tools_release_mapping


@pytest.mark.parametrize(
    "raw,release,build",
    [
        ("12389", "12.3.5", "22544099"),
        ("12453", "12.5.5", "25704436"),
        ("12454", "12.5.6", "25941300"),
        ("13349", "13.1.5", "25544008"),
        ("13350", "13.1.6", "25833820"),
        ("13354", "13.1.10", "25901045"),
    ],
)
def test_each_supported_raw_mapping_has_separate_release_platform_and_cve_sources(
    raw, release, build
):
    got = tools_release_mapping(raw)
    assert got["status"] == "catalog_match"
    assert got["release"]["release_version"] == release
    assert got["release"]["tools_build"] == build
    assert got["release"]["source"] == "https://packages.vmware.com/tools/versions"
    platform = got["release"]["package_platforms"][0]
    assert platform["os"] == "Windows" and "x64" in platform["architecture_labels"]
    assert platform["source"].endswith(f"/{release}/windows/")
    assert {row["cve"] for row in got["advisory_rows"]} == {"CVE-2026-123894", "CVE-2026-123918"}
    assert all(
        row["source"].startswith("https://support.broadcom.com/") and row["matrix_revision"]
        for row in got["advisory_rows"]
    )
    assert got["applicability"] == "unknown"
    assert "observed_platform_and_architecture_unavailable" in got["gaps"]


@pytest.mark.parametrize(
    "raw", [None, 12389, True, "0", "N/A", "12.5.5", "12426", " 12389", "99999"]
)
def test_unknown_or_release_like_values_are_not_arithmetic_mappings(raw):
    got = tools_release_mapping(raw)
    assert got["status"] == "unmapped"
    assert got["release"] is None and got["advisory_rows"] == []
    assert got["applicability"] == "unknown"


def test_architecture_notes_and_distribution_versions_are_not_lost():
    rows = tools_release_mapping("12454")["advisory_rows"]
    assert any("12.4.10" in note for row in rows for note in row["notes"])
    assert any("12.4.11" in note for row in rows for note in row["notes"])
    assert any("distribution vendors" in note for row in rows for note in row["notes"])
    assert all(row["architecture"] == "not specified in matrix" for row in rows)


def test_mutating_a_projection_cannot_change_the_catalog():
    first = tools_release_mapping("13354")
    first["release"]["release_version"] = "tampered"
    first["advisory_rows"][0]["notes"].clear()
    assert tools_release_mapping("13354")["release"]["release_version"] == "13.1.10"
    assert tools_release_mapping("13354")["advisory_rows"][0]["notes"]


def test_platform_branch_restrictions_are_preserved():
    older = tools_release_mapping("12389")
    newer = tools_release_mapping("13354")
    assert "x86" in older["release"]["package_platforms"][0]["architecture_labels"]
    assert "x86" not in newer["release"]["package_platforms"][0]["architecture_labels"]
    windows, mixed = newer["advisory_rows"]
    assert windows["running_on"] == ["Windows"]
    assert mixed["running_on"] == ["Windows", "Linux"]
    assert windows["fixed_versions"]["13.x"] == "13.1.5.0"
    assert mixed["fixed_versions"]["13.x"] == "13.1.10.0"
    assert newer["applicability"] == "unknown"


@pytest.mark.parametrize(
    "raw,version,build,architectures",
    [
        ("12352", "12.2.0", "21223074", ["x64", "x86"]),
        ("12416", "12.4.0", "23259341", ["arm", "x64", "x86"]),
        ("12448", "12.5.0", "24276846", ["arm", "x64"]),
        ("13312", "13.0.0", "24696409", ["arm", "x64"]),
        ("13322", "13.0.10", "25056151", []),
    ],
)
def test_observed_estate_codes_have_exact_catalog_rows(raw, version, build, architectures):
    got = tools_release_mapping(raw)
    assert got["status"] == "catalog_match"
    assert got["release"]["release_version"] == version
    assert got["release"]["tools_build"] == build
    platforms = got["release"]["package_platforms"]
    assert (platforms[0]["architecture_labels"] if platforms else []) == architectures
    assert got["applicability"] == "unknown"


def test_platform_exceptions_keep_subrelease_raw_and_build_unknown():
    rows = tools_release_mapping("12454")["advisory_rows"]
    for row, version, bundle in zip(rows, ["12.4.10", "12.4.11"], ["12.5.5", "12.5.6"]):
        branch = row["platform_exceptions"][0]
        assert branch["os"] == "Windows" and branch["architecture"] == "32-bit"
        assert branch["fixed_version"] == version and branch["included_in_release"] == bundle
        assert branch["raw_code"] is None and branch["tools_build"] is None
        assert branch["source"] == row["source"]
    linux = rows[1]["platform_exceptions"][1]
    assert linux["os"] == "Linux" and linux["package_family"] == "open-vm-tools"
    assert linux["fixed_version"] is None and linux["version_provider"] == "distribution_vendor"
    for value in ["12426", "12427", "12.4.10", "12.4.11"]:
        assert tools_release_mapping(value)["status"] == "unmapped"


def test_distribution_snapshots_are_separate_from_upstream_and_guest_verdict():
    result = tools_release_mapping("13354")
    row = next(r for r in result["advisory_rows"] if r["cve"] == "CVE-2026-123918")
    statuses = row["distribution_rows"]
    ubuntu = [r for r in statuses if r["distribution"] == "Ubuntu"]
    assert ubuntu and all(
        r["status"] == "Needs evaluation" and r["fixed_version"] is None for r in ubuntu
    )
    debian = {r["release"]: r for r in statuses if r["distribution"] == "Debian"}
    assert (
        debian["bookworm"]["status"] == "vulnerable" and debian["bookworm"]["fixed_version"] is None
    )
    assert debian["sid"]["fixed_version"] == "2:13.1.10-1"
    assert all(r["package_kind"] == "source" for r in debian.values())
    rhel = [r for r in statuses if r["distribution"] == "Red Hat Enterprise Linux"]
    assert {r["release"] for r in rhel} == {"7", "8", "9", "10"}
    assert all(r["status"] == "Fix deferred" and r["fixed_version"] is None for r in rhel)
    assert all(
        r["source"].startswith("https://") and r["reviewed_at"] == "2026-12-17" for r in statuses
    )
    assert result["applicability"] == "unknown"


@pytest.mark.parametrize(
    "raw,version,build",
    [
        ("12425", "12.4.9", "24964244"),
        ("13344", "13.1.0", "25218885"),
        ("11365", "11.3.5", "18557794"),
        ("10249", "10.0.9", None),
    ],
)
def test_remaining_published_raw_rows_keep_unknown_builds_and_platforms(raw, version, build):
    mapping = tools_release_mapping(raw)
    assert mapping["status"] == "catalog_match"
    assert mapping["release"]["release_version"] == version
    assert mapping["release"]["tools_build"] == build
    assert mapping["release"]["package_platforms"] == []
    assert mapping["applicability"] == "unknown"
