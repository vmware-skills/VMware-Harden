"""MCP tool implementations for vmware-harden.

Located inside the `vmware_harden` package so the @vmware_tool decorator's
`_infer_skill` walk of `func.__module__` finds `vmware_harden` and tags
audit log rows with skill="harden" instead of "unknown".
"""
import json
import os
from pathlib import Path

from vmware_policy import paginated, vmware_tool

# Module-level state — set by build_server() so tools can read it
_DB_PATH: Path | None = None


def _resolve_db(must_exist: bool = True) -> Path:
    """Return the configured DB path, defaulting to user dir.

    Read tools pass must_exist=True (default) so a missing DB raises a
    teaching error instead of silently creating an empty database that
    would make every later query return "no data".
    """
    path = _DB_PATH or Path(os.path.expanduser("~/.vmware-harden/twin.duckdb"))
    if must_exist and not path.exists():
        raise FileNotFoundError(
            f"Twin DB not found: {path}. No scans have been run yet — "
            "run scan_target (or `vmware-harden scan --target <vc>`) first."
        )
    return path


@vmware_tool(risk_level="low")
def list_baselines() -> dict:
    """List built-in and user-imported baselines.

    Returns: the family list envelope; `items` is a list of
    {id, name, version, applies_to, rule_count, status}. `status` is None for
    production-ready baselines and a maturity marker (e.g.
    "experimental-collector-pending") otherwise — surfaced so a scan self-declares
    a baseline whose results are not yet authoritative. Every discovered baseline
    is loaded, so `total` is the real count and `truncated` is always False.
    """
    from vmware_harden.baselines.loader import list_builtins, load_builtin

    out: list[dict] = []
    for name in list_builtins():
        try:
            b = load_builtin(name)
            out.append(
                {
                    "id": b.id,
                    "name": b.name,
                    "version": b.version,
                    "applies_to": list(b.applies_to),
                    "rule_count": len(b.rules),
                    "status": getattr(b, "status", None),
                }
            )
        except Exception as e:
            out.append({"id": name, "error": f"failed to load: {e}"})
    return paginated(out, total=len(out))


@vmware_tool(risk_level="low")
def list_violations(
    severity: str | None = None, limit: int = 50, offset: int = 0, depth: str = "standard"
) -> dict:
    """[READ] Latest completed snapshot's violations, optionally filtered by severity.

    Bounded output: at most `limit` rows are serialized (default 50) starting at
    `offset`, so a large estate can't flood the LLM/MCP context. Returns an
    envelope: {violations: [...], total, limit, offset, has_more} where `total`
    is the full matching count so nothing is silently hidden — page with `offset`.
    """
    from typing import get_args

    from vmware_policy import next_offset

    from vmware_harden.advisories.catalog import load_catalog
    from vmware_harden.baselines.model import Severity
    from vmware_harden.checks.coverage import coverage_for
    from vmware_harden.posture import catalog_coverage, report_posture
    from vmware_harden.store.schema import SEVERITY_RANK_SQL
    from vmware_harden.store.twin import Twin

    if depth not in {"summary", "standard", "full"}:
        raise ValueError("depth must be summary, standard or full")
    catalog_meta = catalog_coverage(load_catalog())
    valid_severities = set(get_args(Severity))
    if severity is not None and severity not in valid_severities:
        raise ValueError(
            f"Invalid severity {severity!r}. Valid values: "
            f"{', '.join(sorted(valid_severities))}. "
            "Re-run list_violations with one of those exact strings, or omit "
            "the parameter to list violations of all severities."
        )
    if limit < 1:
        raise ValueError(
            f"limit must be >= 1 (got {limit}). Re-run list_violations with "
            "limit=50 (the default) or a larger page size."
        )
    if offset < 0:
        raise ValueError(
            f"offset must be >= 0 (got {offset}). Re-run list_violations with "
            "offset=0 for the first page, then raise offset by limit while the "
            "envelope's has_more is true."
        )

    empty: dict = {
        "violations": [],
        "total": 0,
        "limit": limit,
        "offset": offset,
        "has_more": False,
        "next_offset": None,
        "snapshot": None,
        "catalog_coverage": catalog_meta,
    }
    twin = Twin(_resolve_db())
    try:
        latest = twin.latest_snapshot()
        if latest is None:
            return empty
        where = "WHERE snapshot_id = ?"
        where_params: list = [latest["id"]]
        if severity:
            where += " AND severity = ?"
            where_params.append(severity)

        total = twin.conn.execute(
            f"SELECT COUNT(*) FROM violation {where}",  # nosec B608 - where is fixed clauses with bound '?' params
            where_params,
        ).fetchone()[0]

        sql = (
            "SELECT id, rule_id, node_id, severity, baseline_id, evidence "
            f"FROM violation {where} "  # nosec B608 - where is fixed clauses with bound '?' params
            f"ORDER BY {SEVERITY_RANK_SQL.format(col='severity')}, rule_id "  # nosec B608 - SEVERITY_RANK_SQL is a hardcoded constant, no user input
            "LIMIT ? OFFSET ?"
        )
        rows = twin.conn.execute(sql, [*where_params, limit, offset]).fetchall()
        out: list[dict] = []
        for r in rows:
            try:
                ev = json.loads(r[5]) if r[5] else None
            except Exception:
                ev = None
            out.append(
                {
                    "id": r[0],
                    "rule_id": r[1],
                    "node_id": r[2],
                    "severity": r[3],
                    "baseline_id": r[4],
                    "evidence": ev,
                    "security_posture": report_posture(
                        ev,
                        catalog_meta,
                        observed_at=str(latest.get("scan_finished_at"))
                        if latest.get("scan_finished_at")
                        else None,
                        source_health="stale"
                        if twin.snapshot_standing(latest)["later_unfinished"]
                        else "ok",
                        depth=depth,
                        target=latest.get("target"),
                        node_id=r[2],
                    ),
                }
            )
        # Same reason as scan_target: an empty (or short) violations list is not
        # evidence of compliance when most rules never ran — or ran but found no
        # data on half the hosts — and the agent has no other way to learn that.
        cov = coverage_for(twin, latest["id"])
        return {
            "violations": out,
            "catalog_coverage": catalog_meta,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(out) < total,
            "next_offset": next_offset(len(out), limit, offset, total),
            "coverage": cov.as_dict(),
            "note": cov.summary_line() or None,
            # Which scan these rows come from, and whether later scans of the same
            # target failed — failed scans are excluded, so the rows can be old.
            "snapshot": twin.snapshot_standing(latest),
        }
    finally:
        twin.close()


@vmware_tool(risk_level="low")
def get_remediation(violation_id: str) -> dict | None:
    """[READ] Get the persisted Suggestion for a violation, or None."""
    from vmware_harden.store.twin import Twin

    twin = Twin(_resolve_db())
    try:
        sugg = twin.get_suggestion(violation_id)
        if sugg is None:
            return None
        return sugg.model_dump(mode="json")
    finally:
        twin.close()


@vmware_tool(risk_level="low")
def list_drift_events(limit: int = 50) -> dict:
    """[READ] Latest completed snapshot's change events.

    Returns the family list envelope. `total` is the real count of the
    snapshot's change events, from a COUNT(*) over the same predicate — it hits
    idx_change_event_snapshot, so it costs one index probe and lets a page that
    happens to fill `limit` be reported as complete instead of possibly-more.
    """
    from vmware_harden.store.twin import Twin

    twin = Twin(_resolve_db())
    try:
        latest = twin.latest_snapshot()
        if latest is None:
            return paginated([], limit=limit, total=0, snapshot=None)
        total = twin.conn.execute(
            "SELECT COUNT(*) FROM change_event WHERE snapshot_id = ?",
            [latest["id"]],
        ).fetchone()[0]
        rows = twin.conn.execute(
            "SELECT node_id, field, old_value, new_value, detected_at "
            "FROM change_event WHERE snapshot_id = ? "
            "ORDER BY node_id, field LIMIT ?",
            [latest["id"], limit],
        ).fetchall()
        events = [
            {
                "node_id": r[0],
                "field": r[1],
                "old_value": r[2],
                "new_value": r[3],
                "detected_at": str(r[4]) if r[4] else None,
            }
            for r in rows
        ]
        envelope = paginated(
            events, limit=limit, total=total, snapshot=twin.snapshot_standing(latest)
        )
        # Drift is only as wide as the scan was. Saying which node types this
        # snapshot collected stops "no drift" from being read as "nothing
        # changed anywhere" when a baseline covered only hosts.
        covered_types, uncollected = twin.collection_record(latest["id"])
        envelope["collected_types"] = covered_types
        # The note comes from the scope the scan recorded, not from the
        # collectors that failed: in the case this exists for — a narrower
        # baseline than last time — nothing fails, and deriving the note from
        # failures left both surfaces silent (independent review, 2026-09-16).
        scope = twin.diff_scope_record(latest["id"])
        envelope["drift_scope"] = scope
        note = (scope or {}).get("note")
        if uncollected:
            types = sorted({t for entry in uncollected for t in entry["node_types"]})
            failure = (
                f"Collector failure means {', '.join(types)} was not collected at all."
            )
            note = f"{note} {failure}" if note else failure
        envelope["drift_note"] = note
        return envelope
    finally:
        twin.close()


@vmware_tool(risk_level="low")
def get_baseline_rules(baseline_id: str) -> dict:
    """[READ] Return all rules of a given baseline.

    Returns the family list envelope. The whole baseline is loaded either way,
    so `total` is the real rule count and `truncated` is always False.
    """
    from vmware_harden.baselines.loader import load_builtin

    b = load_builtin(baseline_id)
    rules = [
        {
            "id": r.id,
            "title": r.title,
            "severity": r.severity,
            "category": r.category,
        }
        for r in b.rules
    ]
    return paginated(rules, total=len(rules))


@vmware_tool(risk_level="medium")
def scan_target(
    target: str, baseline: str = "cis-vmware-esxi-8.0-subset"
) -> dict:
    """[READ] Run a scan for `target` against `baseline`. Returns counts.

    `violations` alone does not say whether the estate is compliant — read
    `coverage` with it. When `coverage.complete` is false, part of the baseline
    reached no verdict, and that part is unknown rather than passing. Two
    distinct causes, both reported: `coverage.undetermined` rules were never run
    because nothing collects the data they check, and
    `coverage.node_checks_undetermined` per-node checks were skipped because a
    rule that did run found no value on that node (unreachable host,
    insufficient privilege). Report both to the user; do not describe an estate
    as compliant while either is above zero.
    """
    from vmware_harden.checks.coverage import coverage_for
    from vmware_harden.cli.runner import run_scan
    from vmware_harden.store.twin import Twin

    db_path = _resolve_db(must_exist=False)  # scan legitimately creates the DB
    snap_id = run_scan(target=target, baseline=baseline, db=str(db_path))
    twin = Twin(db_path)
    try:
        host_count = twin.conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE type='host' AND target=?",
            [target],
        ).fetchone()[0]
        viol_count = twin.conn.execute(
            "SELECT COUNT(*) FROM violation WHERE snapshot_id=?", [snap_id]
        ).fetchone()[0]
        # An agent reading `violations: 0` will tell the user the estate is
        # compliant. Return alongside it how much of the baseline actually ran,
        # so that conclusion is only available when it is true.
        cov = coverage_for(twin, snap_id)
        # A collector that could not run is not a smaller estate: the rules over
        # its node types are undetermined, and the scan says so here rather than
        # leaving "violations: 0" to be read as a clean firewall.
        covered_types, uncollected = twin.collection_record(snap_id)
        note = cov.summary_line() or None
        # The agent that ran the scan is the one acting on it, so it gets the
        # same drift scope `list_drift_events` reports — the release notes said
        # so before the code did (independent review, 2026-09-16).
        scope = twin.diff_scope_record(snap_id)
        if scope and scope.get("note"):
            note = f"{scope['note']} {note}" if note else scope["note"]
        if uncollected:
            types = sorted({t for entry in uncollected for t in entry["node_types"]})
            gap = (
                f"{', '.join(types)} was not collected "
                f"({'; '.join(e['reason'] for e in uncollected)}), so every rule over "
                f"those types is undetermined, not compliant."
            )
            note = f"{gap} {note}" if note else gap
        return {
            "snapshot_id": snap_id,
            "target": target,
            "baseline": baseline,
            "hosts": host_count,
            "violations": viol_count,
            "coverage": cov.as_dict(),
            "collected_types": covered_types,
            "uncollected": uncollected,
            "drift_scope": scope,
            "note": note,
        }
    finally:
        twin.close()
