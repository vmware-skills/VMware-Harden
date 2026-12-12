"""Mechanical checks on the shipped advisory catalog (形态 #6).

The catalog is hand-maintained data that decides whether a host is reported
vulnerable. These tests tie every fix to the build KB snapshot, so a typo in a
build number fails here instead of turning into a wrong verdict.
"""

from datetime import date

import pytest

from vmware_harden.advisories.catalog import load_builds, load_catalog
from vmware_harden.advisories.match import Component, evaluate, parse_version

#: The date the VMSA response matrices below were read. ``as_of`` must cover it,
#: or a clean scan would claim more freshness than the data has.
VERIFIED_ON = date(2026, 12, 12)


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


@pytest.fixture(scope="module")
def builds():
    return load_builds()


def test_catalog_loads_and_is_not_empty(catalog):
    assert catalog.advisories, "the shipped catalog has no advisories"


def test_advisory_ids_are_unique(catalog):
    ids = [a.id for a in catalog.advisories]
    assert len(ids) == len(set(ids))


def test_no_advisory_postdates_the_catalog(catalog):
    for a in catalog.advisories:
        assert a.published <= catalog.as_of, a.id


def test_every_fix_matches_the_build_snapshot(catalog, builds):
    by_label = {r["label"]: r for r in builds["releases"]}
    checked = 0
    for adv in catalog.advisories:
        for line in adv.affected:
            for fix in line.fixed:
                row = by_label.get(fix.label)
                assert row is not None, f"{adv.id}: {fix.label!r} not in builds.yaml"
                assert row["product"] == line.product, (adv.id, fix.label)
                assert row["build"] == fix.build, (adv.id, fix.label, row["build"], fix.build)
                parsed = parse_version(row["version"])
                assert parsed == (line.line, fix.update), (adv.id, fix.label, parsed)
                checked += 1
    assert checked, "no fixes were checked — the comparison above ran on nothing"


def test_fixed_releases_have_dates_before_the_catalog_boundary(catalog, builds):
    by_label = {r["label"]: r for r in builds["releases"]}
    for adv in catalog.advisories:
        for line in adv.affected:
            for fix in line.fixed:
                released = by_label[fix.label]["released"]
                assert isinstance(released, date), (adv.id, fix.label)
                assert released <= catalog.as_of, (adv.id, fix.label)
                # A consolidated advisory can include fixes released earlier.
                # VMSA-2026-0006 explicitly includes ESXi U3i/U3j and 9.1 GA.


def test_builds_snapshot_has_no_duplicate_labels(builds):
    labels = [r["label"] for r in builds["releases"]]
    assert len(labels) == len(set(labels))


def test_every_advisory_cites_its_vmsa_page_and_nvd(catalog):
    for a in catalog.advisories:
        assert any("SecurityAdvisories" in s for s in a.sources), a.id
        assert any("nvd.nist.gov" in s for s in a.sources), a.id


def test_eol_dates_are_dates(catalog):
    for product, lines in catalog.eol.items():
        for line, when in lines.items():
            assert isinstance(when, date), (product, line)
            assert parse_version(line) is not None, (product, line)


# ---------------------------------------------------------------------------
# Entries whose fix is the build named in the VMSA response matrix itself.
# Broadcom's build-number KB could not be read, so these builds are tied to the
# advisory page and the matching release-notes page instead. These tests fail
# if the entry, its build, or either of those citations disappears.
# ---------------------------------------------------------------------------


def _advisory(catalog, advisory_id):
    return next(a for a in catalog.advisories if a.id == advisory_id)


def _rows(advisory, product, line):
    return [r for r in advisory.affected if r.product == product and r.line == line]


def _fixes(row):
    return [(f.update, f.build, f.label) for f in row.fixed]


def test_vmsa_2024_0013_carries_the_esxi_builds_named_in_the_matrix(catalog):
    adv = _advisory(catalog, "VMSA-2024-0013")
    assert {c.id for c in adv.cves} == {
        "CVE-2024-37085",
        "CVE-2024-37086",
        "CVE-2024-37087",
    }

    [esxi8] = _rows(adv, "esxi", "8.0")
    assert esxi8.cves == ["CVE-2024-37085", "CVE-2024-37086"]
    assert _fixes(esxi8) == [(3, 24022510, "ESXi 8.0 Update 3")]

    esxi7 = {cve: row for row in _rows(adv, "esxi", "7.0") for cve in row.cves}
    # The matrix says "No Patch Planned" for CVE-2024-37085 on 7.0.
    assert _fixes(esxi7["CVE-2024-37085"]) == []
    assert _fixes(esxi7["CVE-2024-37086"]) == [(3, 23794019, "ESXi 7.0 Update 3sq")]
    # vCenter rows carry version labels only, so they stay uncatalogued.
    assert adv.uncatalogued_products == ["vcenter"]


def test_vmsa_2020_0023_carries_the_esxi_7_build_named_in_the_matrix(catalog):
    adv = _advisory(catalog, "VMSA-2020-0023")
    assert [c.id for c in adv.cves] == ["CVE-2020-3992"]
    assert [c.kev for c in adv.cves] == [True]

    [esxi7] = _rows(adv, "esxi", "7.0")
    assert _fixes(esxi7) == [(1, 17119627, "ESXi 7.0 Update 1a")]
    # The 6.x fixes are patch images with no numeric build, and the vCenter
    # rows belong to other CVEs in the same advisory. Neither is guessed at.
    assert adv.uncatalogued_products == ["vcenter"]


def test_matrix_entries_cite_the_advisory_and_release_notes_that_name_the_build(catalog):
    adv13 = _advisory(catalog, "VMSA-2024-0013")
    assert any("SecurityAdvisories/0/24505" in s for s in adv13.sources)
    assert any("vsphere-esxi-803-release-notes" in s for s in adv13.sources)
    assert any("vsphere-esxi-70u3q-release-notes" in s for s in adv13.sources)
    assert any("nvd.nist.gov" in s and "CVE-2024-37085" in s for s in adv13.sources)

    adv23 = _advisory(catalog, "VMSA-2020-0023")
    assert any("SecurityAdvisories/0/23590" in s for s in adv23.sources)
    assert any("vsphere-esxi-70u1a" in s for s in adv23.sources)
    assert any("nvd.nist.gov" in s and "CVE-2020-3992" in s for s in adv23.sources)


@pytest.mark.parametrize(
    ("product", "version", "build", "advisory_id", "expected"),
    [
        # Build named in the matrix: fixed at it, affected below it.
        ("esxi", "8.0.3", 24022510, "VMSA-2024-0013", "fixed"),
        ("esxi", "8.0.3", 24022509, "VMSA-2024-0013", "affected"),
        # 7.0 U3sq fixes CVE-2024-37086 but CVE-2024-37085 has no patch there,
        # and an affected CVE outranks a fixed one.
        ("esxi", "7.0.3", 23794019, "VMSA-2024-0013", "affected"),
        # vCenter rows exist in the advisory but not with a build.
        ("vcenter", "8.0.3", 24022510, "VMSA-2024-0013", "unknown"),
        # CVE-2020-3992's 7.0 fix, and the incomplete October patch below it.
        ("esxi", "7.0.1", 17119627, "VMSA-2020-0023", "fixed"),
        ("esxi", "7.0.1", 17119626, "VMSA-2020-0023", "affected"),
        # 6.x is listed only as a patch image, so the catalog says nothing.
        ("esxi", "6.7.0", 20000000, "VMSA-2020-0023", "unknown"),
        ("vcenter", "8.0.3", 24022510, "VMSA-2020-0023", "unknown"),
    ],
)
def test_matrix_builds_drive_the_verdict(catalog, product, version, build, advisory_id, expected):
    adv = _advisory(catalog, advisory_id)
    verdict = evaluate(Component(product, version, build), adv, catalog)
    assert verdict.status == expected, verdict.reason


def test_vmsa_2024_0019_u2e_stays_unknown_without_a_matrix_build(catalog):
    adv = _advisory(catalog, "VMSA-2024-0019")
    [row] = _rows(adv, "vcenter", "8.0")
    assert row.unknown_updates == [2], (
        "8.0 U2e may carry the reissued fix, but its matrix gives no build; "
        "do not resolve it without one"
    )
    verdict = evaluate(Component("vcenter", "8.0.2", 24000000), adv, catalog)
    assert verdict.status == "unknown", verdict.reason


def test_catalog_boundary_covers_the_matrix_observation_date(catalog):
    assert catalog.as_of >= VERIFIED_ON, (
        "as_of must move forward when entries are verified against the matrices; "
        "otherwise a clean scan claims a freshness the data does not have"
    )
