"""MCP tool implementations for vmware-harden.

Located inside the `vmware_harden` package so the @vmware_tool decorator's
`_infer_skill` walk of `func.__module__` finds `vmware_harden` and tags
audit log rows with skill="harden" instead of "unknown".
"""
import json
import os
from pathlib import Path

from vmware_policy import paginated, vmware_tool

from vmware_harden.policy_roles import _snapshot_target_scope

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
    VM rows also carry `component_evidence`: raw snapshot-local GuestInfo Tools
    values and their gaps, plus selected source-bound catalog mappings. Observed
    platform/architecture and the current CVE verdict remain unknown.
    """
    from typing import get_args

    from vmware_policy import next_offset

    from vmware_harden.advisories.catalog import load_catalog
    from vmware_harden.baselines.model import Severity
    from vmware_harden.checks.coverage import coverage_for
    from vmware_harden.component_evidence import tools_for_node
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
                    "component_evidence": tools_for_node(twin, latest["id"], r[2]),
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


#: `scan_target`'s `note` is a convenience summary: the complete lists live in
#: `coverage`, `drift_scope` and `uncollected`. Bound it so a verbose — or
#: hostile, since collector failure text can quote a remote error body — reason
#: cannot fill the model's context. The measured worst case was 834 characters
#: before this was split into bounded sections.
_SCAN_NOTE_MAX_CHARS = 600
_SCAN_NOTE_SECTION_CHARS = 220
_SCAN_NOTE_MAX_ITEMS = 6
_SCAN_NOTE_MAX_REASON_CHARS = 120


def _short_items(values) -> str:
    """Sorted comma list capped at `_SCAN_NOTE_MAX_ITEMS`, with the rest counted."""
    ordered = sorted(str(v) for v in values)
    shown = ", ".join(ordered[:_SCAN_NOTE_MAX_ITEMS])
    hidden = len(ordered) - _SCAN_NOTE_MAX_ITEMS
    return f"{shown} (+{hidden} more)" if hidden > 0 else shown


def _clamp_text(text: str, limit: int) -> str:
    """Collapse whitespace and cut on a character boundary, never mid-word."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _bounded_note(parts: list[str | None]) -> str | None:
    """Join sections under a hard cap; each section keeps its leading claim."""
    sections = [
        _clamp_text(part, _SCAN_NOTE_SECTION_CHARS) for part in parts if part and part.strip()
    ]
    note = " ".join(sections)
    if not note:
        return None
    return _clamp_text(note, _SCAN_NOTE_MAX_CHARS)


def _uncollected_note(uncollected: list[dict]) -> str | None:
    if not uncollected:
        return None
    types = sorted({t for entry in uncollected for t in entry.get("node_types", [])})
    reasons = _short_items(
        _clamp_text(
            f"{entry.get('collector', 'collector')}: {entry.get('reason', '')}",
            _SCAN_NOTE_MAX_REASON_CHARS,
        )
        for entry in uncollected
    )
    return (
        f"{_short_items(types)} was not collected ({reasons}), so every rule over "
        "those types is undetermined, not compliant. Full reasons are in `uncollected`."
    )


def _drift_note(scope: dict | None) -> str | None:
    if not scope:
        return None
    parts: list[str] = []
    if scope.get("not_compared"):
        parts.append(
            f"Not compared: {_short_items(scope['not_compared'])} — this scan did not "
            "collect them, so whether those nodes changed is unknown."
        )
    if scope.get("unconcluded"):
        parts.append(
            f"Collected but 0 rows returned: {_short_items(scope['unconcluded'])} — "
            "an empty answer is not proof of an empty estate, so removals were not concluded."
        )
    if scope.get("first_real_read"):
        parts.append(
            f"First read with rows for: {_short_items(scope['first_real_read'])} — "
            "earlier reads returned 0 rows, so no change is claimed."
        )
    if scope.get("no_base_in_window"):
        parts.append(
            f"No base found for {_short_items(scope['no_base_in_window'])} in the "
            f"{scope.get('searched_snapshots', 0)} prior scans searched, and older scans "
            "were not read — whether they were ever collected cannot be told from here."
        )
    if scope.get("first_seen"):
        parts.append(f"First scan to collect: {_short_items(scope['first_seen'])}.")
    return " ".join(parts) or None


def _coverage_note(cov) -> str | None:
    """The coverage warning without its unbounded lists of rules and nodes."""
    parts: list[str] = []
    if not cov.tracked:
        parts.append(
            "This snapshot predates coverage tracking — how many of its rules could "
            "actually be evaluated is unknown. Re-scan to find out."
        )
    if not cov.node_tracked:
        parts.append(
            "This snapshot records which rules could be evaluated but not which nodes "
            "each rule could judge. Re-scan to find out."
        )
    if cov.undetermined:
        parts.append(
            f"{cov.undetermined} of {cov.total} rules could not be evaluated, so their "
            "result is unknown, not compliant "
            "(per-rule reasons are in coverage.undetermined_rules)."
        )
    if cov.rules_without_targets:
        parts.append(
            f"{len(cov.rules_without_targets)} rule(s) ran but found no node of the type "
            "they check, so they judged nothing."
        )
    if cov.unmeasured_nodes:
        parts.append(
            f"{len(cov.unmeasured_nodes)} node(s) supplied no measurement at all, so no "
            "rule judged them in either direction."
        )
    if cov.node_checks_undetermined:
        parts.append(
            f"{cov.node_checks_undetermined} of {cov.node_checks_total} per-node checks "
            f"could not be made across {cov.nodes_affected} node(s), so those nodes are "
            "unknown rather than compliant (details are in coverage.undetermined_node_checks)."
        )
    return " ".join(parts) or None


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
        # The agent that ran the scan is the one acting on it, so it gets the
        # same drift scope `list_drift_events` reports — the release notes said
        # so before the code did (independent review, 2026-09-16).
        scope = twin.diff_scope_record(snap_id)
        # Each section keeps its leading claim, and the full lists stay in the
        # structured fields below. The note used to concatenate every gap reason
        # and every scope list with no bound (834 characters measured on a real
        # scan), which lets a remote error body control how much context the
        # agent has left.
        note = _bounded_note(
            [
                _uncollected_note(uncollected),
                _drift_note(scope),
                _coverage_note(cov),
            ]
        )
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


@_snapshot_target_scope
@vmware_tool(risk_level="low", sensitive_params=["source_reports", "context_evidence"])
def get_security_posture_report(
    snapshot_id: str,
    target: str,
    asset_ids: list[str],
    evaluated_at: str | None = None,
    max_age_hours: int = 168,
    before_snapshot_id: str | None = None,
    source_reports: list[dict] | None = None,
    context_evidence: list[dict] | None = None,
) -> dict:
    """[READ] Explicit historical snapshot evidence from the configured local Twin."""
    from vmware_harden.security_report import SecurityReportError, report_from_file

    # Use only the server-configured local file; the caller cannot supply a path.
    try:
        path = _resolve_db()
    except (OSError, ValueError):
        raise SecurityReportError(
            "Select an existing local Twin in the server configuration."
        ) from None
    return report_from_file(
        path,
        snapshot_id,
        target=target,
        asset_ids=asset_ids,
        evaluated_at=evaluated_at,
        max_age_hours=max_age_hours,
        before_snapshot_id=before_snapshot_id,
        source_reports=source_reports,
        context_evidence=context_evidence,
    )
