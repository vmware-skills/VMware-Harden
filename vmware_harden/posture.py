"""Pure, additive security posture projections. No configuration or network reads."""

from datetime import date, datetime

from vmware_policy import sanitize

from vmware_harden.advisories.model import Catalog

_EXPOSURE = {"affected", "fixed", "not_affected", "not_applicable", "unknown"}


def catalog_coverage(catalog: Catalog, *, evaluated_on: date | None = None) -> dict[str, object]:
    """Coverage is catalog contents, never an estimate of all known vulnerabilities."""
    day = evaluated_on or date.today()
    stale = day != catalog.as_of
    uncovered: list[dict[str, object]] = []
    if day > catalog.as_of:
        uncovered.append(
            {
                "scope": "advisories_after_catalog_date",
                "after": catalog.as_of.isoformat(),
                "through": day.isoformat(),
                "count": None,
                "reason": (
                    "Official response matrices after catalog_as_of are not verified or enumerated"
                ),
            }
        )
    if day < catalog.as_of:
        uncovered.append(
            {
                "scope": "historical_catalog_provenance",
                "count": None,
                "reason": "Catalog checked after requested observation date",
            }
        )
    for a in catalog.advisories:
        for r in a.affected:
            if r.unknown_updates:
                uncovered.append(
                    {
                        "scope": "branch_updates",
                        "advisory": a.id,
                        "product": r.product,
                        "line": r.line,
                        "updates": list(r.unknown_updates),
                        "count": None,
                    }
                )
        if a.uncatalogued_products:
            uncovered.append(
                {
                    "scope": "uncatalogued_products",
                    "advisory": a.id,
                    "products": list(a.uncatalogued_products),
                    "count": None,
                }
            )
    if catalog.cache_health == "failed":
        uncovered.append(
            {"scope": "enrichment_cache", "count": None, "reason": catalog.cache_reason}
        )
    return {
        "catalog_as_of": catalog.as_of.isoformat(),
        "evaluated_on": day.isoformat(),
        "source_health": "failed"
        if catalog.cache_health == "failed"
        else "stale"
        if stale
        else "ok",
        "enrichment_cache_health": catalog.cache_health,
        "covered_advisories": [a.id for a in catalog.advisories],
        "covered_cves": sorted({c.id for a in catalog.advisories for c in a.cves}),
        "covered_branches": [
            {
                "advisory": a.id,
                "product": r.product,
                "line": r.line,
                "cves": list(r.cves),
                "unknown_updates": list(r.unknown_updates),
            }
            for a in catalog.advisories
            for r in a.affected
        ],
        "covered_products": sorted({v for a in catalog.advisories for v in a.products}),
        "coverage_kind": "catalog_entries_not_estate_or_all_advisories",
        "uncovered_count": None,
        "uncovered": uncovered,
    }


def _fact(
    status: str = "unknown",
    *,
    source: str | None = None,
    observed_at: str | None = None,
    health: str = "unknown",
    reason: str | None = None,
) -> dict[str, object]:
    return {
        "status": status,
        "source": source,
        "observed_at": observed_at,
        "source_health": health,
        "uncovered_count": None,
        "unknown_reason": reason if status == "unknown" else None,
    }


def _valid_time(value: object) -> bool:
    try:
        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return True
    except (ValueError, TypeError):
        return False


def four_facts(
    exposure: str,
    coverage: dict[str, object],
    *,
    source: str | None = None,
    observed_at: str | None = None,
    exposure_source_health: str = "unknown",
    baseline: dict[str, object] | None = None,
    mitigation: dict[str, object] | None = None,
    patch: dict[str, object] | None = None,
    depth: str = "standard",
) -> dict[str, object]:
    """Normalize trusted evidence; missing inputs never imply absent/fixed.

    Explicit evidence dictionaries are a pure internal interface, not a vendor API.
    verified=True must mean caller-verified scope/identity/time, not a configured flag.
    Production report callers currently supply no mitigation or active-process evidence.
    """
    if depth not in {"summary", "standard", "full"}:
        raise ValueError("depth must be summary, standard or full")
    historical = exposure if exposure in _EXPOSURE else "unknown"
    healthy = (
        coverage["source_health"] == "ok"
        and bool(source)
        and _valid_time(observed_at)
        and exposure_source_health == "ok"
    )
    facts: dict[str, object] = {
        "exposure": {
            **_fact(
                historical if healthy else "unknown",
                source=source,
                observed_at=observed_at,
                health=coverage["source_health"]
                if coverage["source_health"] != "ok"
                else exposure_source_health,
                reason="Catalog/source coverage stale, failed or missing valid provenance"
                if not healthy
                else "Exposure not measured",
            ),
            "historical_catalog_verdict": historical,
        },
        "mitigation": _fact(reason="No verified effective compensating-control evidence"),
        "patch": _fact(reason="No active-process patch evidence; task/version is insufficient"),
        "baseline": _fact(reason="No scoped baseline verdict supplied"),
    }
    for name, evidence, allowed in [
        ("mitigation", mitigation, {"effective", "configured_not_verified", "absent"}),
        (
            "patch",
            patch,
            {"running_fixed", "applied_pending_restart", "not_applied", "not_applicable"},
        ),
        ("baseline", baseline, {"pass", "fail", "not_applicable"}),
    ]:
        if not isinstance(evidence, dict):
            continue
        status = evidence.get("status")
        if (
            evidence.get("verified") is not True
            or evidence.get("source_health") != "ok"
            or not evidence.get("source")
            or not _valid_time(evidence.get("observed_at"))
            or status not in allowed
        ):
            continue
        if name == "patch":
            if status == "running_fixed" and evidence.get("active_processes_fixed") is not True:
                continue
            if status == "applied_pending_restart" and not (
                evidence.get("applied") is True
                and (
                    evidence.get("old_processes_running") is True
                    or evidence.get("restart_required") is True
                )
            ):
                continue
        facts = {
            **facts,
            name: _fact(
                str(status),
                source=sanitize(str(evidence["source"])),
                observed_at=sanitize(str(evidence["observed_at"])),
                health="ok",
            ),
        }
    # Depth never removes statuses, provenance, dates or unknowns.
    return {
        "facts": facts,
        "catalog_coverage": coverage,
        "observed_at": observed_at,
        "depth": depth,
        "uncovered": coverage["uncovered"],
    }


def report_posture(
    evidence: object,
    coverage: dict[str, object],
    *,
    observed_at: str | None = None,
    depth: str = "standard",
    target: str | None = None,
    node_id: str | None = None,
    source_health: str = "unknown",
) -> dict[str, object]:
    """Retain existing historical violation evidence; add a separate current posture."""
    ev = evidence if isinstance(evidence, dict) else {}
    record = four_facts(
        ev.get("status", "unknown"),
        coverage,
        source="persisted_snapshot_evidence",
        exposure_source_health=source_health,
        observed_at=observed_at,
        depth=depth,
    )
    return {
        **record,
        "target": sanitize(str(target)) if target is not None else None,
        "node_id": sanitize(str(node_id)) if node_id is not None else None,
    }
