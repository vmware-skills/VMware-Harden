"""Selected official component matrices retain their product and platform scope."""

import pytest

from vmware_harden.advisories.response_matrix import assess_components, load_matrix


def evidence(product, component, version, **extra):
    return {
        "asset_id": "asset-1",
        "target": "lab",
        "product": product,
        "component": component,
        "version": version,
        "source": "fixture inventory",
        "observed_at": "2026-12-20T12:00:00Z",
        **extra,
    }


def verdict(record, cve):
    out = assess_components({"components": [record]})
    return next(r for r in out["components"][0]["verdicts"] if r["cve"] == cve)


def test_six_products_have_source_scoped_rows():
    assert {r.product for r in load_matrix()} == {
        "nsx",
        "avi",
        "tools",
        "operations",
        "horizon",
        "vks",
    }


@pytest.mark.parametrize(
    "version,expected",
    [
        ("4.2.1.3", "affected"),
        ("4.2.1.4", "fixed"),
        ("4.2.2.0", "affected"),
        ("4.2.2.1", "fixed"),
        ("5.0.0", "unknown"),
    ],
)
def test_nsx_specific_update_branch_wins(version, expected):
    assert verdict(evidence("nsx", "nsx", version), "CVE-2025-22243")["status"] == expected


def test_avi_patch_label_is_not_a_generic_version_order():
    assert (
        verdict(evidence("avi", "avi-controller", "30.2.1"), "CVE-2025-22217")["status"]
        == "affected"
    )
    assert (
        verdict(evidence("avi", "avi-controller", "30.2.1-2p5"), "CVE-2025-22217")["status"]
        == "fixed"
    )
    assert (
        verdict(evidence("avi", "avi-controller", "30.2.1-2p6"), "CVE-2025-22217")["status"]
        == "unknown"
    )


def test_tools_architecture_and_vendor_backport_boundaries():
    cve = "CVE-2025-41246"
    assert (
        verdict(evidence("tools", "tools", "12.4.9", os="windows", architecture="x86"), cve)[
            "status"
        ]
        == "fixed"
    )
    assert (
        verdict(evidence("tools", "tools", "12.4.9", os="windows", architecture="x64"), cve)[
            "status"
        ]
        == "affected"
    )
    assert verdict(evidence("tools", "tools", "12.4.9", os="windows"), cve)["status"] == "unknown"
    assert (
        verdict(evidence("tools", "tools", "12.4.9", os="linux"), cve)["status"] == "not_affected"
    )
    assert (
        verdict(
            evidence(
                "tools",
                "tools",
                "12.5.0",
                os="linux",
                distribution="ubuntu",
                package_version="2:12.5.0-1~ubuntu0.24.04.2",
            ),
            "CVE-2025-41244",
        )["status"]
        == "unknown"
    )


def test_operations_cves_do_not_transfer_to_tools():
    record = evidence("tools", "tools", "13.0.5", os="windows", architecture="x64")
    assert "CVE-2025-41245" not in {
        r["cve"] for r in assess_components({"components": [record]})["components"][0]["verdicts"]
    }
    assert (
        verdict(evidence("operations", "operations", "8.18.5"), "CVE-2025-41245")["status"]
        == "fixed"
    )


def test_vks_service_version_is_not_kubernetes_or_supervisor_version():
    cve = "CVE-2026-126533"
    assert verdict(evidence("vks", "vkr", "1.33.6"), cve)["status"] == "affected"
    assert verdict(evidence("vks", "vks-service", "3.4.0"), cve)["status"] == "unknown"
    assert verdict(evidence("vks", "supervisor", "9.1.2"), cve)["status"] == "unknown"
    assert (
        verdict(
            evidence(
                "vks", "supervisor", "1.34.1", deployment_product="vcf", deployment_version="9.1.2"
            ),
            cve,
        )["status"]
        == "affected"
    )


def test_horizon_component_and_windows_scope_are_explicit():
    cve = "CVE-2025-25230"
    assert (
        verdict(evidence("horizon", "horizon-client", "2503", os="windows"), cve)["status"]
        == "fixed"
    )
    assert (
        verdict(evidence("horizon", "horizon-server", "2503", os="windows"), cve)["status"]
        == "unknown"
    )
    assert (
        verdict(evidence("horizon", "horizon-client", "2503", os="linux"), cve)["status"]
        == "unknown"
    )


def test_missing_source_clock_and_inventory_are_not_safety_evidence():
    record = evidence("operations", "operations", "8.18.5")
    record["observed_at"] = None
    out = assess_components({"components": [record]})
    assert out["components"][0]["verdicts"][0]["status"] == "unknown"
    out = assess_components({"components": []})
    assert out["estate_coverage"] == "unknown" and out["components"] == []


def test_detection_exports_cannot_supply_component_version_facts():
    with pytest.raises(ValueError):
        assess_components({"components": [{"Signature Id": "42", "CVE(s)": "CVE-2025-22243"}]})


def test_non_numeric_suffix_and_32bit_carrier_tag_remain_unknown():
    assert (
        verdict(
            evidence("tools", "tools", "12.5.4", os="windows", architecture="x86"), "CVE-2025-41246"
        )["status"]
        == "unknown"
    )
    assert (
        verdict(evidence("tools", "tools", "12.5.0-junk", os="linux"), "CVE-2025-41246")["status"]
        == "unknown"
    )


def test_assess_cli_retains_sources_and_four_independent_facts(tmp_path):
    import json

    from typer.testing import CliRunner

    from vmware_harden.cli.advisories import app

    path = tmp_path / "components.json"
    path.write_text(
        json.dumps({"components": [evidence("operations", "operations", "8.18.5")]}),
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["assess", str(path)])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    row = data["components"][0]["verdicts"][0]
    assert row["status"] == row["facts"]["exposure"]["historical_catalog_verdict"] == "fixed"
    assert row["facts"]["exposure"]["status"] == "unknown"
    assert all(
        row["facts"][key]["status"] == "unknown" for key in ["patch", "baseline", "mitigation"]
    )
    assert row["response_rows"][0]["revision"] == "VMSA-2025-0015.1"
    path.write_text("private-malformed", encoding="utf-8")
    result = CliRunner().invoke(app, ["assess", str(path)])
    assert result.exit_code == 2 and "private-malformed" not in result.output
    assert "Traceback" not in result.output


def test_resource_is_strict_and_every_row_has_a_source_clock():
    from datetime import date
    from importlib import resources

    import yaml

    path = resources.files("vmware_harden.advisories").joinpath("response-matrix.yaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert len(data) == len(load_matrix()) == 23
    for row in load_matrix():
        assert isinstance(row.checked_on, date)
        assert row.source.startswith("https://")
        if row.revision is not None:
            assert row.advisory in row.revision
        else:
            assert row.product == "horizon" and row.published is None and row.updated is None
        assert row.cves and row.official_product and row.component


def test_build_only_and_ambiguous_clock_do_not_invent_version_evidence():
    row = evidence("nsx", "nsx", None, build=99999999)
    assert verdict(row, "CVE-2025-22243")["status"] == "unknown"
    row = evidence("nsx", "nsx", "4.2.2.1")
    row["observed_at"] = "2026-12-20T12:00:00"
    assert verdict(row, "CVE-2025-22243")["status"] == "unknown"


def test_deployment_version_cannot_supply_operations_component_version():
    record = evidence(
        "operations", "operations", None, deployment_product="vcf", deployment_version="9.1.2"
    )
    assert verdict(record, "CVE-2025-41244")["status"] == "unknown"
    record["version"] = "9.0.1.0"
    assert verdict(record, "CVE-2025-41244")["status"] == "fixed"
    record["version"] = "8.18.5"
    assert verdict(record, "CVE-2025-41244")["status"] == "unknown"
