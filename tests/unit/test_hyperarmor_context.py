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


@pytest.mark.unit
def test_summary_counts_are_preserved_not_replaced() -> None:
    result = posture_with_context({**_summary(), "summaryAgeSeconds": 12})
    summary = result["hyperarmor_context"]["summary"]

    assert summary["totals"]["hypervisors"] == 1
    assert summary["totals"]["agentRollout"]["installed"] == 1
    assert summary["totals"]["enrollment"]["enrolled"] == 1
    assert summary["asOf"] == "2026-01-01T00:00:00Z"


@pytest.mark.unit
def test_null_summary_age_is_accepted_and_preserved() -> None:
    # Monitor sends null when its summary is newer than the requested asOf.
    context = posture_with_context({**_summary(), "summaryAgeSeconds": None})[
        "hyperarmor_context"
    ]

    assert "summaryAgeSeconds" in context
    assert context["summaryAgeSeconds"] is None


@pytest.mark.unit
def test_cli_rejects_oversized_input_before_parsing(tmp_path) -> None:
    # Valid JSON plus trailing whitespace: without the size gate this would parse
    # and exit 0, so the assertion distinguishes the gate from JSON validation.
    path = tmp_path / "oversized.json"
    payload = json.dumps(_summary())
    path.write_text(payload + " " * (1024 * 1024 + 1 - len(payload)), encoding="utf-8")

    result = CliRunner().invoke(app, ["report", "hyperarmor-context", str(path)])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert _single_error_line(result.stderr) == "Invalid HyperArmor context."


@pytest.mark.unit
@pytest.mark.parametrize("kind", ["invalid_json", "missing"])
def test_cli_rejects_unreadable_input(tmp_path, kind: str) -> None:
    path = tmp_path / "input.json"
    if kind == "invalid_json":
        path.write_text("{not json", encoding="utf-8")

    result = CliRunner().invoke(app, ["report", "hyperarmor-context", str(path)])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert _single_error_line(result.stderr) == "Invalid HyperArmor context."


def _single_error_line(stderr: str) -> str:
    lines = [line for line in stderr.splitlines() if line.strip()]
    assert len(lines) == 1, stderr
    return lines[0].strip()


def _bad_alias(value: dict) -> None:
    value["source"]["target"] = "1lab"


def _naive_timestamp(value: dict) -> None:
    value["observedAt"] = "2026-01-01T00:00:00"


def _bad_freshness(value: dict) -> None:
    value["summaryFreshness"] = "weird"


def _negative_count(value: dict) -> None:
    # Keep the group's sum valid so only the per-count check can reject it.
    value["summary"]["totals"]["agentRollout"]["installed"] = 2
    value["summary"]["totals"]["agentRollout"]["notInstalled"] = -1


def _bool_count(value: dict) -> None:
    value["summary"]["totals"]["agentRollout"]["installed"] = True


@pytest.mark.unit
@pytest.mark.parametrize(
    "mutate",
    [
        _bad_alias,
        _naive_timestamp,
        _bad_freshness,
        _negative_count,
        _bool_count,
    ],
    ids=["alias", "naive_time", "freshness", "negative", "bool"],
)
def test_individual_invalid_shapes_are_rejected(mutate) -> None:
    value = _summary()
    mutate(value)

    with pytest.raises(ValueError):
        posture_with_context(value)
