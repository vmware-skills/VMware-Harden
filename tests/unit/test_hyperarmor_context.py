import json

import pytest
from typer.testing import CliRunner

from vmware_harden.cli.main import app
from vmware_harden.hyperarmor_context import posture_with_context


def _deployment() -> dict[str, object]:
    return {
        "asOf": "2026-01-01T00:00:00Z",
        "inventoryFreshnessMinutes": 30,
        "totals": {
            "hypervisors": 1,
            "agentRollout": {
                "installed": 1,
                "notInstalled": 0,
                "unknown": 0,
                "queryFailed": 0,
            },
            "enrollment": {
                "enrolled": 1,
                "pending": 0,
                "failed": 0,
                "notEnrolled": 0,
            },
            "inventory": {"stale": 0, "lastObservedAt": None},
        },
        "outOfScopeHypervisors": 0,
        "staleInventoryExcluded": 0,
    }


def _summary() -> dict[str, object]:
    return {
        "source": {"kind": "hyperarmor_deployment_summary", "target": "lab"},
        "observedAt": "2026-01-01T00:00:00Z",
        "summaryFreshness": "fresh",
        "summary": _deployment(),
    }


@pytest.mark.unit
def test_fleet_counts_never_promote_asset_facts() -> None:
    result = posture_with_context(_summary())

    assert result["hyperarmor_context"]["source"]["verification"] == "unverified_input"
    assert all(fact["status"] == "unknown" for fact in result["facts"].values())


@pytest.mark.unit
def test_cli_consumes_local_summary_without_promoting_facts(tmp_path) -> None:
    path = tmp_path / "summary.json"
    path.write_text(json.dumps(_summary()), encoding="utf-8")

    result = CliRunner().invoke(app, ["report", "hyperarmor-context", str(path)])

    assert result.exit_code == 0, result.output
    parsed = json.loads(result.output)
    assert all(fact["status"] == "unknown" for fact in parsed["facts"].values())
    assert parsed["hyperarmor_context"]["source"]["target"] == "lab"


@pytest.mark.unit
@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"source": {"kind": "other", "target": "lab"}},
        {
            **_summary(),
            "summary": {
                **_deployment(),
                "totals": {
                    "hypervisors": 1,
                    "agentRollout": {
                        "installed": 0,
                        "notInstalled": 0,
                        "unknown": 0,
                        "queryFailed": 0,
                    },
                    "enrollment": {
                        "enrolled": 0,
                        "pending": 0,
                        "failed": 0,
                        "notEnrolled": 0,
                    },
                    "inventory": {"stale": 0, "lastObservedAt": None},
                },
            },
        },
    ],
)
def test_invalid_context_is_rejected(payload) -> None:
    with pytest.raises(ValueError):
        posture_with_context(payload)
