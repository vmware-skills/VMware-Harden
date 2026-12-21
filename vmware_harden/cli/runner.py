"""End-to-end scan + report orchestration."""
import json
import os
from collections.abc import Callable
from pathlib import Path

import typer
from vmware_policy import sanitize

from vmware_harden.baselines.loader import load_builtin
from vmware_harden.baselines.model import Baseline
from vmware_harden.checks.coverage import coverage_for
from vmware_harden.checks.runner import CheckRunner
from vmware_harden.collectors.base import (
    Collector,
    CollectorDependencyError,
    CollectorError,
)
from vmware_harden.collectors.datastores import DatastoreCollector
from vmware_harden.collectors.dfw import DFWCollector
from vmware_harden.collectors.hosts import HostCollector
from vmware_harden.collectors.vcenter import VCenterCollector
from vmware_harden.collectors.vms import VMCollector
from vmware_harden.component_evidence import tools_for_node
from vmware_harden.install import COLLECTORS_EXTRA, ISOLATION_NOTE, install_extra
from vmware_harden.store.twin import Twin

# Map node_type → collector class. Each collector's `collect` writes the
# corresponding type='X' rows. Some baselines reference both dfw_section
# and dfw_rule; one DFWCollector covers both.
_COLLECTOR_MAP: dict[str, type[Collector]] = {
    "host": HostCollector,
    "vm": VMCollector,
    "datastore": DatastoreCollector,
    "dfw_rule": DFWCollector,
    "dfw_section": DFWCollector,  # same collector handles both
    "vcenter": VCenterCollector,
}


#: Where a scan's progress lines go. ``run_scan`` is shared by two callers with
#: opposite requirements: `vmware-harden scan` wants the lines on stdout, and
#: the ``scan_target`` MCP tool must not put a byte there — under the stdio
#: transport stdout is the JSON-RPC channel, and a progress line lands inside a
#: protocol frame (observed corrupting a real session, 2026-08-30).
#:
#: A sink resolves that without either caller compromising: the CLI passes
#: ``typer.echo``, the MCP path passes nothing. The two alternatives were
#: weighed and rejected:
#:
#: * Move the lines to stderr. Legal under the transport, but it changes the
#:   CLI's output channel for every existing user and script, to fix a problem
#:   the CLI does not have.
#: * Wrap the MCP tool in ``contextlib.redirect_stdout``. That rebinds
#:   ``sys.stdout`` process-wide, not per call. FastMCP runs sync tools in a
#:   worker thread while the event loop writes JSON-RPC responses to the real
#:   stdout, so a concurrent response would be redirected away mid-run — a
#:   guard that loses frames instead of corrupting them.
ProgressSink = Callable[[str], None]


def _silent(message: str) -> None:
    """Default sink: say nothing.

    Silent rather than ``typer.echo`` on purpose. The dangerous direction is a
    caller that forgets, and a caller that forgets on the MCP surface breaks
    the protocol, while one that forgets on a terminal merely loses progress
    text. Default to the failure nobody has to debug.
    """


def _resolve_db_path(db: str) -> Path:
    p = Path(os.path.expanduser(db))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _open_twin(db: str) -> Twin:
    return Twin(_resolve_db_path(db))


def _rows_written(twin: Twin, snapshot_id: str, node_type: str) -> int:
    """How many nodes of ``node_type`` this snapshot actually holds.

    Counted from the rows rather than taken from the collector's return value:
    one collector writes several types (DFW writes sections and rules), so its
    single total cannot say which type came back empty — and "came back empty"
    is the state drift must not read as a deletion.
    """
    return twin.conn.execute(
        "SELECT COUNT(*) FROM node_state ns JOIN nodes n ON n.id = ns.node_id "
        "WHERE ns.snapshot_id = ? AND n.type = ?",
        [snapshot_id, node_type],
    ).fetchone()[0]


def _types_with_rows(twin: Twin, snapshot_id: str) -> set[str]:
    """Node types this snapshot actually holds rows for."""
    return {
        r[0]
        for r in twin.conn.execute(
            "SELECT DISTINCT n.type FROM nodes n JOIN node_state ns ON ns.node_id = n.id "
            "WHERE ns.snapshot_id = ?",
            [snapshot_id],
        ).fetchall()
    }


def _collectors_with_types(baseline: Baseline) -> list[tuple[type[Collector], tuple[str, ...]]]:
    """``(collector, node_types)`` for a baseline, each collector once.

    The node types travel with the collector because a failure has to be
    recorded against the types nobody could then read: one DFW collector covers
    both ``dfw_section`` and ``dfw_rule``, and the rules over those types are
    unknown afterwards rather than compliant.
    """
    by_class: dict[type[Collector], list[str]] = {}
    for node_type in baseline.applies_to:
        cls = _COLLECTOR_MAP.get(node_type)
        if cls is None:
            continue
        by_class.setdefault(cls, []).append(node_type)
    return [(cls, tuple(types)) for cls, types in by_class.items()]


def run_scan(
    target: str,
    baseline: str,
    db: str,
    progress: ProgressSink | None = None,
) -> str:
    """Scan target vCenter against the named baseline, persist to Twin.

    Returns the snapshot id. On any failure the snapshot is marked
    status='failed' (so it never becomes the "latest" snapshot for reports)
    and the error is re-raised.

    Args:
        progress: Called with each progress line. Omit it and the scan runs
            silently — the only correct behaviour for a caller whose stdout is
            a protocol channel. `vmware-harden scan` passes ``typer.echo``.
            See :data:`ProgressSink`.

    Note the one line this still writes without asking: the failure notice
    below goes to **stderr**, which the MCP stdio transport reserves for
    exactly that and never parses. Only stdout is off limits.
    """
    say = progress or _silent
    twin = _open_twin(db)
    try:
        snap_id = twin.start_snapshot(target)
        say(f"Snapshot {snap_id} started against {target}")

        try:
            b = load_builtin(baseline)
            say("Baseline loaded: " + _baseline_definition_label(b))
            if b.status == "experimental-collector-pending":
                say("WARNING: Collector prerequisites pending verification; "
                    "this baseline definition is not authoritative.")
            # One collector failing used to take the whole scan with it: a
            # baseline listing dfw_rule died on a missing NSX config, and the 17
            # host/vm/datastore rules never ran (lab, 2026-09-16). Each
            # collector is now attempted on its own and its failure recorded
            # against the node types it would have read.
            covered: list[str] = []
            counts: dict[str, int] = {}
            uncollected: dict[str, str] = {}
            failed: list[dict] = []
            first_error: Exception | None = None
            for collector_cls, node_types in _collectors_with_types(b):
                label = collector_cls.__name__.replace("Collector", "").lower()
                try:
                    n = collector_cls(twin).collect(snap_id, target)
                except Exception as e:  # noqa: BLE001 — recorded below, never swallowed
                    first_error = first_error or e
                    # The exception text can carry a remote error body
                    # (NSX/vCenter answer verbatim) and travels into MCP
                    # results and the drift note — remote-controllable
                    # text, so it goes through the family sanitizer
                    # (control and Unicode-format chars stripped before
                    # the 500-char cut; a private copy here was the 23rd
                    # duplicate and weaker — reviews, 2026-09-16).
                    reason = sanitize(f"{type(e).__name__}: {e}")
                    if isinstance(e, ModuleNotFoundError):
                        # The install command is the whole value of this error.
                        # Recording only "No module named 'pyVim'" dropped the
                        # remedy for every scan where another collector worked
                        # (independent review, 2026-09-16).
                        pkg = (e.name or "dependency").replace("_", "-")
                        reason = (
                            f"{pkg} not installed — run: "
                            f"{install_extra(COLLECTORS_EXTRA)}. {ISOLATION_NOTE}"
                        )
                    failed.append(
                        {
                            "node_types": list(node_types),
                            "collector": collector_cls.__name__,
                            "reason": reason,
                        }
                    )
                    uncollected.update({t: reason for t in node_types})
                    say(f"  {label} collector FAILED — {reason}")
                    say(
                        f"    Rules over {', '.join(node_types)} are reported "
                        "undetermined, not compliant."
                    )
                    continue
                covered.extend(node_types)
                say(f"  Collected {n} {label} entities")
                if n == 0:
                    say(
                        f"    0 rows returned — an empty answer is not proof of an "
                        f"empty estate; removals of {', '.join(node_types)} will not "
                        f"be concluded from this scan."
                    )
            if not covered:
                # Nothing was read at all. That is a failed scan, not a scan
                # with gaps — the handlers below mark it failed and re-raise.
                raise first_error if first_error is not None else CollectorError(
                    f"No collector ran for baseline {b.id!r}: its applies_to "
                    f"({', '.join(b.applies_to)}) names no collectable node type."
                )
            # What a collector WROTE, not only what the baseline declared. The
            # DFW collector writes dfw_section rows for a baseline that lists
            # only dfw_rule, and taking the type list from applies_to left those
            # rows compared by nobody and named by nothing — a renamed or
            # vanished firewall section vanished with them (independent review,
            # 2026-09-16). Declared-but-empty types stay, at 0.
            covered = sorted(set(covered) | _types_with_rows(twin, snap_id))
            counts = {t: _rows_written(twin, snap_id, t) for t in covered}
            twin.record_collection(snap_id, covered, failed, counts)

            violations = CheckRunner(twin).run_baseline(snap_id, b, uncollected=uncollected)

            # Drift, per node type, against the most recent prior scan that
            # collected that type — and a record of what could not be compared,
            # so an empty drift list is never read as "nothing changed".
            from vmware_harden.drift.diff import diff_since_prior, persist_events

            events, scope = diff_since_prior(twin, snap_id)
            persist_events(twin, snap_id, events)
            twin.record_diff_scope(snap_id, scope.as_dict())
            if events:
                say(f"  Detected {len(events)} drift events from prior scans")
            if scope.note:
                say(f"  {scope.note}")

            twin.finish_snapshot(snap_id)
        except ModuleNotFoundError as e:
            twin.finish_snapshot(snap_id, status="failed")
            pkg = (e.name or "dependency").replace("_", "-")
            # Not RuntimeError: this message is authored, but RuntimeError is
            # Python's generic catch-all and is deliberately off the MCP
            # allowlist, so raising one here reduced the whole instruction to
            # "RuntimeError: operation failed." on the scan_target surface.
            raise CollectorDependencyError(
                # Order and length are both load-bearing: the MCP surface caps
                # this at 500 characters and truncates silently, and two of the
                # substrings (target, baseline id) are the caller's. Remedy
                # first, expendable evidence last, and short enough that a long
                # vCenter FQDN cannot push the remedy out.
                f"{pkg} not installed — run: {install_extra(COLLECTORS_EXTRA)}, "
                f"then re-run `vmware-harden scan --target {target}`. "
                f"{ISOLATION_NOTE} "
                f"Baseline {baseline!r} needs that collector. Snapshot "
                f"{snap_id} was marked 'failed' and is excluded from reports."
            ) from e
        except Exception as e:
            twin.finish_snapshot(snap_id, status="failed")
            typer.echo(
                f"Scan of {target!r} failed; snapshot {snap_id} marked 'failed' "
                f"and excluded from reports. Cause: {e}",
                err=True,
            )
            raise

        say(f"Found {len(violations)} violations against {b.id}")
        # A violation count on its own reads as a verdict. Say in the same
        # breath how much of the baseline actually ran, or "0 violations"
        # against a mostly-unevaluated baseline reads as "compliant".
        cov = coverage_for(twin, snap_id)
        if not cov.complete:
            say(f"  {cov.summary_line()}")
            say(
                "  Run `vmware-harden report` to see which rules and nodes, and why."
            )
        return snap_id
    finally:
        twin.close()


#: CSV columns. The advisory columns are empty for query-rule violations.
_CSV_FIELDS = (
    "rule",
    "node",
    "node_name",
    "severity",
    "status",
    "version",
    "build",
    "fixed_in",
    "kev",
    "cves",
    "catalog_as_of",
    "kev_refreshed_at",
    "reason",
    "security_posture",
    "component_evidence",
)


def _evidence(raw: object) -> dict:
    try:
        ev = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return ev if isinstance(ev, dict) else {}


def _advisory_suffix(raw: object) -> str:
    """`` → fix: …; KEV`` for an advisory violation; empty for anything else."""
    ev = _evidence(raw)
    if "catalog_as_of" not in ev:
        return ""
    fix = ev.get("fixed_in") or "no public fix"
    kev = "; KEV (exploited in the wild)" if ev.get("kev") else ""
    checked = ev.get("kev_refreshed_at")
    when = f"KEV checked {checked[:10]}" if checked else "KEV per shipped catalog"
    return f" → fix: {fix}{kev} [{when}]"


#: A cell starting with one of these is a formula to a spreadsheet. Node names
#: come from the vCenter inventory, so they are prefixed with a quote.
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: object) -> object:
    if isinstance(value, str) and value.startswith(_FORMULA_LEAD):
        return "'" + value
    return value


def _write_csv(rows: list, twin: Twin | None = None, snapshot_id: str | None = None) -> None:
    """One row per violation, then one per node or rule that could not be judged.

    The unknowns are rows, not a footnote: this format is the one handed to
    another team, and a file listing only violations reads as "everything else
    is fine" (independent review, 2026-10-19). Header always written.
    """
    import csv
    import io

    from vmware_harden.advisories.catalog import load_catalog
    from vmware_harden.posture import catalog_coverage, report_posture

    catalog_meta = catalog_coverage(load_catalog())
    snap = None
    if twin is not None and snapshot_id:
        row = twin.conn.execute(
            "SELECT id, target, scan_started_at, scan_finished_at, status "
            "FROM snapshots WHERE id = ?",
            [snapshot_id],
        ).fetchone()
        if row:
            snap = dict(
                zip(
                    ("id", "target", "scan_started_at", "scan_finished_at", "status"),
                    row,
                    strict=True,
                )
            )
    when = str(snap.get("scan_finished_at")) if snap and snap.get("scan_finished_at") else None
    target = snap.get("target") if snap else None
    health = (
        "stale"
        if snap and twin.snapshot_standing(snap)["later_unfinished"]
        else "ok"
        if snap
        else "unknown"
    )

    def posture(ev: object, node: str | None = None) -> dict[str, object]:
        return report_posture(
            ev,
            catalog_meta,
            observed_at=when,
            target=target,
            node_id=node,
            source_health=health,
        )

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()

    def emit(row: dict) -> None:
        writer.writerow({k: _csv_safe(v) for k, v in row.items()})

    emit(
        {
            "rule": "__catalog_coverage__",
            "status": "unknown" if catalog_meta["source_health"] != "ok" else "coverage_only",
            "catalog_as_of": catalog_meta["catalog_as_of"],
            "reason": "Catalog entries are not complete estate/vulnerability coverage",
            "security_posture": json.dumps(posture({})),
        }
    )
    for rule, node, name, severity, raw in rows:
        ev = _evidence(raw)
        kev = ev.get("kev")
        emit(
            {
                "rule": rule,
                "node": node,
                "node_name": name,
                "severity": severity,
                "status": ev.get("status", ""),
                "version": ev.get("version", ""),
                "build": ev.get("build", ""),
                "fixed_in": ev.get("fixed_in") or "",
                "kev": "" if kev is None else str(bool(kev)).lower(),
                "cves": ";".join(ev.get("cves", [])),
                "catalog_as_of": ev.get("catalog_as_of", ""),
                "kev_refreshed_at": ev.get("kev_refreshed_at") or "",
                "reason": ev.get("reason", ""),
                "security_posture": json.dumps(posture(ev, node), ensure_ascii=False),
                "component_evidence": json.dumps(
                    tools_for_node(twin, snapshot_id, node)
                    if twin is not None and snapshot_id
                    else None,
                    ensure_ascii=False,
                ),
            }
        )
    if twin is not None and snapshot_id is not None:
        blank = {k: "" for k in _CSV_FIELDS}
        for rule, node, name, reason in twin.conn.execute(
            "SELECT g.rule_id, g.node_id, COALESCE(n.name, ''), g.missing_attributes "
            "FROM rule_node_gap g LEFT JOIN nodes n ON n.id = g.node_id "
            "WHERE g.snapshot_id = ? ORDER BY g.rule_id, g.node_id",
            [snapshot_id],
        ).fetchall():
            emit(
                {
                    **blank,
                    "rule": rule,
                    "node": node,
                    "node_name": name,
                    "status": "unknown",
                    "reason": reason,
                    "security_posture": json.dumps(posture({}, node)),
                }
            )
        for rule, reason in twin.conn.execute(
            "SELECT rule_id, COALESCE(reason, '') FROM rule_outcome "
            "WHERE snapshot_id = ? AND outcome = 'undetermined' ORDER BY rule_id",
            [snapshot_id],
        ).fetchall():
            emit(
                {
                    **blank,
                    "rule": rule,
                    "status": "undetermined",
                    "reason": reason,
                    "security_posture": json.dumps(posture({})),
                }
            )
    typer.echo(buf.getvalue(), nl=False)


def _baseline_definition_label(baseline: Baseline) -> str:
    status = sanitize(baseline.status) if baseline.status is not None else "production-ready"
    authoritative = "true" if baseline.status is None else "false"
    return (
        f"{sanitize(baseline.id)}; status={status}; authoritative={authoritative}; "
        f"version={sanitize(baseline.version)}"
    )


def _current_baseline_labels(twin: Twin, snapshot_id: str) -> list[str]:
    ids = twin.conn.execute(
        "SELECT baseline_id FROM rule_outcome WHERE snapshot_id = ? "
        "UNION SELECT baseline_id FROM violation WHERE snapshot_id = ? "
        "ORDER BY baseline_id", [snapshot_id, snapshot_id],
    ).fetchall()
    labels = []
    for (baseline_id,) in ids:
        try:
            baseline = load_builtin(baseline_id)
            if baseline.id != baseline_id:
                raise ValueError("definition ID mismatch")
        except Exception:
            # A current/custom definition may have been removed or become
            # unreadable. Its absence supplies no maturity fact about history.
            labels.append(f"{sanitize(baseline_id)}; status=unknown; authoritative=unknown")
        else:
            labels.append(_baseline_definition_label(baseline))
    return labels or ["unknown (snapshot baseline IDs unavailable)"]


def run_report(db: str, format: str = "text", limit: int = 500) -> None:
    """Print a report of the most recent completed snapshot's violations.

    At most `limit` rows are printed (default 500); a truncation note tells the
    user the true total so a huge estate can't silently flood stdout/JSON.

    **Writes to stdout, so no MCP tool may call this.** It is a CLI renderer,
    reached only from ``cli/report.py``; the agent-facing equivalent is
    ``mcp.tools.list_violations``, which returns the same rows as data. If a
    tool ever does need this, give it a sink the way ``run_scan`` has one —
    stdout is the JSON-RPC channel under the stdio transport, and
    ``tests/eval/regression/test_mcp_tools_write_nothing_to_stdout.py`` will
    fail the moment a registered tool writes there.
    """
    from vmware_harden.store.schema import SEVERITY_RANK_SQL

    # Do not silently create the DB file just to report on it (item: a
    # report run must never leave an empty database behind).
    db_path = Path(os.path.expanduser(db))
    if not db_path.exists():
        typer.echo("No scans yet. Run `vmware-harden scan --target <vc>` first.")
        return

    twin = Twin(db_path)
    try:
        latest = twin.latest_snapshot()
        if latest is None:
            typer.echo("No completed scans yet. Run `vmware-harden scan --target <vc>` first.")
            return

        total = twin.conn.execute(
            "SELECT COUNT(*) FROM violation WHERE snapshot_id = ?",
            [latest["id"]],
        ).fetchone()[0]
        rows = twin.conn.execute(
            f"""
            SELECT v.rule_id, v.node_id, COALESCE(n.name, '[orphan]') AS name,
                   v.severity, v.evidence
            FROM violation v
            LEFT JOIN nodes n ON n.id = v.node_id
            WHERE v.snapshot_id = ?
            ORDER BY {SEVERITY_RANK_SQL.format(col="v.severity")}, v.rule_id
            LIMIT ?
            """,  # nosec B608 - SEVERITY_RANK_SQL is a hardcoded constant, no user input
            [latest["id"], limit],
        ).fetchall()
        truncated = total > len(rows)
        cov = coverage_for(twin, latest["id"])
        standing = twin.snapshot_standing(latest)
        from vmware_harden.advisories.catalog import load_catalog
        from vmware_harden.posture import catalog_coverage, report_posture

        catalog_meta = catalog_coverage(load_catalog())

        if format == "csv":
            _write_csv(rows, twin, latest["id"])
            if truncated:
                typer.echo(
                    f"# Showing {len(rows)} of {total} violations "
                    f"(limited by --limit {limit}).",
                    err=True,
                )
        elif format == "json":
            violations = [
                {
                    "rule": r[0],
                    "node": r[1],
                    "name": r[2],
                    "severity": r[3],
                    "evidence": json.loads(r[4]) if r[4] else None,
                    "security_posture": report_posture(
                        _evidence(r[4]),
                        catalog_meta,
                        observed_at=str(latest.get("scan_finished_at"))
                        if latest.get("scan_finished_at")
                        else None,
                        target=latest.get("target"),
                        node_id=r[1],
                        source_health="stale" if standing["later_unfinished"] else "ok",
                    ),
                    "component_evidence": tools_for_node(twin, latest["id"], r[1]),
                }
                for r in rows
            ]
            # Object, not the bare list this used to emit. A list gives a script
            # no way to tell "nothing was wrong" from "almost nothing was
            # checked" — both are `[]`. Callers that iterated the top level need
            # to read ["violations"]; the release notes call this out.
            typer.echo(
                json.dumps(
                    {
                        "violations": violations,
                        "coverage": cov.as_dict(),
                        "catalog_coverage": catalog_meta,
                        "snapshot": standing,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            if truncated:
                typer.echo(
                    f"# Showing {len(rows)} of {total} violations "
                    f"(limited by --limit {limit}).",
                    err=True,
                )
        else:
            # Name the snapshot before anything else: a failed scan is kept out of
            # reports, so these rows can be much older than the scan just run.
            typer.echo(standing["headline"])
            typer.echo("Historical scan maturity: not recorded")
            for label in _current_baseline_labels(twin, latest["id"]):
                typer.echo("Baseline current definition: " + label)
                if "status=experimental-collector-pending;" in label:
                    typer.echo("WARNING: Current definition has unverified collector "
                               "prerequisites; coverage counts alone do not establish "
                               "authoritative compliance.")
            typer.echo(
                "Catalog as of "
                + catalog_meta["catalog_as_of"]
                + "; current exposure source: "
                + catalog_meta["source_health"]
                + "; mitigation/patch/baseline: unknown unless separately measured"
            )
            typer.echo(
                "Security posture: "
                + json.dumps(
                    report_posture(
                        {},
                        catalog_meta,
                        observed_at=str(latest.get("scan_finished_at"))
                        if latest.get("scan_finished_at")
                        else None,
                        target=latest.get("target"),
                        source_health="stale" if standing["later_unfinished"] else "ok",
                    )
                )
            )
            if standing["note"]:
                typer.echo(f"WARNING: {standing['note']}")
            typer.echo("")
            if not rows:
                # Never a bare "No violations." when part of the scan reached no
                # verdict: that sentence is the false-compliance claim in three
                # words. "checks", not "rules" — a rule that ran can still have
                # judged nothing about a host whose data was missing.
                typer.echo(
                    "No violations among the checks that could be made."
                    if not cov.complete else "No violations."
                )
            else:
                posture_groups: dict[str, str] = {}
                for r in rows:
                    typer.echo(
                        f"  [{r[3].upper():8s}] {r[0]:30s} {r[1]} ({r[2]})"
                        f"{_advisory_suffix(r[4])}"
                    )
                    component = tools_for_node(twin, latest["id"], r[1])
                    if component is not None:
                        typer.echo("    Component evidence: " + json.dumps(component))
                    serialized = json.dumps(
                        report_posture(
                            _evidence(r[4]),
                            catalog_meta,
                            observed_at=str(latest.get("scan_finished_at"))
                            if latest.get("scan_finished_at")
                            else None,
                            target=latest.get("target"),
                            node_id=r[1],
                            source_health="stale" if standing["later_unfinished"] else "ok",
                        ),
                        sort_keys=True,
                    )
                    label = posture_groups.setdefault(
                        serialized, f"P{len(posture_groups) + 1:03d}"
                    )
                    typer.echo(f"    Security posture: {label}")
                typer.echo("Security posture details (shared by matching references):")
                for serialized, label in posture_groups.items():
                    typer.echo(f"  {label}: {serialized}")

                if truncated:
                    typer.echo(
                        f"\nShowing {len(rows)} of {total} violations "
                        f"(limited by --limit {limit}). Raise --limit to see more."
                    )
                else:
                    typer.echo(f"\nTotal: {len(rows)} violations")

            if not cov.complete:
                typer.echo(f"\n{cov.summary_line()}")
                # Only when there is a list to print: an untracked snapshot has
                # no rules to name, and a bare "Not evaluated:" header with
                # nothing under it reads as a rendering fault.
                if cov.undetermined_rules:
                    typer.echo("Not evaluated:")
                    for rule_id, reason in cov.undetermined_rules:
                        typer.echo(f"  {rule_id:30s} {reason}")
                    if cov.undetermined_rules_truncated:
                        # Say the list is a page. The count above is complete,
                        # but a short list beside a large count reads as "the
                        # rest were fine".
                        typer.echo(
                            f"  ... and more; showing "
                            f"{len(cov.undetermined_rules)} of {cov.undetermined}."
                        )
                # Separate heading from the one above: these rules DID run. The
                # actionable fix is different too — not "wait for a collector"
                # but "check that node's reachability and the account's
                # privileges", so conflating the two lists would send the reader
                # after the wrong thing.
                # Ahead of the per-rule list, because it explains a whole run
                # of its lines at once: eight rules "missing data" on one host
                # is one fact, not eight, and the reader who cannot see that
                # goes looking for eight collectors.
                if cov.unmeasured_nodes:
                    typer.echo("Never measured (no rule judged them, either way):")
                    for node_id, why in cov.unmeasured_nodes:
                        typer.echo(f"  {node_id:24s} {why}")
                if cov.undetermined_node_checks:
                    typer.echo("Not judged on these nodes (why, per node):")
                    for rule_id, node_id, missing in cov.undetermined_node_checks:
                        typer.echo(f"  {rule_id:30s} {node_id:24s} {missing}")
                    if cov.undetermined_node_checks_truncated:
                        typer.echo(
                            f"  ... and more; showing "
                            f"{len(cov.undetermined_node_checks)} of "
                            f"{cov.node_checks_undetermined}."
                        )
    finally:
        twin.close()
