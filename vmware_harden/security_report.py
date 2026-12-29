"""Read-only projections of explicit historical Twin snapshots and selected assets."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import duckdb
from vmware_policy import sanitize
from vmware_policy._redaction import _redact_secrets_text

from vmware_harden.checks.coverage import coverage_for
from vmware_harden.posture import catalog_coverage, four_facts
from vmware_harden.store.twin import Twin

_FINGERPRINT = re.compile(r"[0-9a-fA-F]{64}")
_ENTITY_TYPES = {"host": "HostSystem", "vm": "VirtualMachine", "datastore": "Datastore"}
_TABLES = {"snapshots", "nodes", "node_state", "rule_outcome", "rule_node_gap", "violation"}


class SecurityReportError(ValueError):
    """Closed, authored input/source failure; never include raw external values."""


def _safe(value: Any) -> str:
    return sanitize(_redact_secrets_text(str(value)), 200)


def _public(value):
    if isinstance(value, str):
        return _safe(value)
    if isinstance(value, dict):
        return {str(k): _public(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_public(v) for v in value]
    return value


def _identity(*values: str) -> str:
    return hashlib.sha256(json.dumps(values, ensure_ascii=True).encode()).hexdigest()


def _aware(value, *, naive_utc=False):
    parsed = (
        value
        if isinstance(value, datetime)
        else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    )
    if parsed.tzinfo is None:
        if not naive_utc:
            raise SecurityReportError("Use an explicit timezone for report evaluation time.")
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError:
        raise SecurityReportError("UTC time is outside the supported range.") from None


def _schema(twin):
    tables = dict(
        twin.conn.execute(
            "SELECT table_name,table_type FROM information_schema.tables WHERE table_schema='main'"
        ).fetchall()
    )
    if not {"snapshots", "nodes", "node_state"} <= tables.keys():
        raise SecurityReportError("The selected file lacks the required Twin snapshot tables.")
    if any(tables.get(name) not in (None, "BASE TABLE") for name in _TABLES):
        raise SecurityReportError("Select a Twin database with stored tables, not external views.")
    return {
        name: {
            r[0]
            for r in twin.conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema='main' AND table_name=?",
                [name],
            ).fetchall()
        }
        for name in _TABLES
    }


def _snapshot(twin, schema, sid, target, now, max_age_hours):
    optional = ["scan_finished_at", "time_basis", "covered_types", "failed_collectors"]
    columns = [name if name in schema["snapshots"] else "NULL" for name in optional]
    row = twin.conn.execute(
        "SELECT target,scan_started_at,status,"  # nosec B608
        + ",".join(columns)
        + " FROM snapshots WHERE id=?",
        [sid],
    ).fetchone()  # Column identifiers above are fixed constants; values are bound.
    if row is None or row[0] != target:
        raise SecurityReportError("Snapshot not found for the exact requested target.")
    start = finish = None
    time_reason = "snapshot_time_basis_unknown"
    if row[4] == "utc_naive":
        try:
            start, finish = [_aware(v, naive_utc=True) for v in [row[1], row[3]]]
            if finish < start or finish > now:
                start = finish = None
                time_reason = "snapshot_time_inconsistent_or_future"
            else:
                time_reason = None
        except (ValueError, TypeError):
            time_reason = "snapshot_time_incomplete"
    try:
        covered = json.loads(row[5]) if row[5] else None
        failed = json.loads(row[6]) if row[6] else None
        if covered is not None and (
            type(covered) is not list or any(type(v) is not str for v in covered)
        ):
            covered = None
        if type(failed) is not list or any(
            type(v) is not dict
            or type(v.get("node_types")) is not list
            or not v["node_types"]
            or any(type(t) is not str for t in v["node_types"])
            for v in failed
        ):
            failed = None
        else:
            failed = [
                {
                    "node_types": v["node_types"],
                    "collector": _safe(v["collector"])
                    if type(v.get("collector")) is str
                    else "unknown",
                    "reason": _safe(v["reason"])
                    if type(v.get("reason")) is str
                    else "collection failed",
                }
                for v in failed
            ]
    except (ValueError, TypeError):
        covered = failed = None
    return {
        "id": _safe(sid),
        "identity": _identity(target, sid),
        "target": _safe(target),
        "status": _safe(row[2]),
        "stored_started_at": _safe(row[1]),
        "stored_finished_at": _safe(row[3]) if row[3] is not None else None,
        "started_at_utc": start.isoformat() if start else None,
        "finished_at_utc": finish.isoformat() if finish else None,
        "time_basis": "utc_naive" if finish else "unknown",
        "time_reason": time_reason,
        "freshness": "unknown"
        if finish is None
        else "stale"
        if (now - finish).total_seconds() > max_age_hours * 3600
        else "fresh",
        "covered_types": covered,
        "failed_collectors": _public(failed),
    }, failed


def _outcomes(twin, schema, sid):
    if not schema["rule_outcome"]:
        return []
    optional = ["comparison_evidence", "nodes_in_scope", "nodes_undetermined"]
    columns = [name if name in schema["rule_outcome"] else "NULL" for name in optional]
    rows = twin.conn.execute(
        "SELECT id,baseline_id,rule_id,outcome,reason,"  # nosec B608
        + ",".join(columns)
        + " FROM rule_outcome WHERE snapshot_id=? ORDER BY baseline_id,rule_id,id",
        [sid],
    ).fetchall()  # Column identifiers above are fixed constants; values are bound.
    out = []
    for row in rows:
        try:
            meta = json.loads(row[5]) if row[5] else {}
        except (TypeError, ValueError):
            meta = {}
        if type(meta) is not dict:
            meta = {}
        out.append(
            {
                "id": row[0],
                "baseline": row[1],
                "rule": row[2],
                "outcome": row[3],
                "reason": row[4],
                "meta": meta,
                "nodes_in_scope": row[6],
                "nodes_undetermined": row[7],
            }
        )
    return out


def _state(twin, schema, sid, node, target):
    if "target" not in schema["nodes"]:
        return None, None, False
    row = twin.conn.execute(
        "SELECT n.type,ns.state_json,ns.state_hash FROM node_state ns "
        "JOIN nodes n ON n.id=ns.node_id "
        "WHERE ns.snapshot_id=? AND ns.node_id=? AND n.target=?",
        [sid, node, target],
    ).fetchone()
    if not row:
        return None, None, False
    try:
        value = json.loads(row[1])
        valid = (
            type(value) is dict
            and hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest() == row[2]
        )
    except (ValueError, TypeError):
        value, valid = None, False
    return row[0], value if type(value) is dict else None, valid


def _catalog(now):
    from vmware_harden.advisories.catalog import load_catalog

    try:
        return catalog_coverage(load_catalog(), evaluated_on=now.date())
    except Exception:
        return {
            "source_health": "failed",
            "catalog_as_of": None,
            "uncovered": [{"scope": "catalog_source_unavailable", "count": None}],
            "uncovered_count": None,
        }


def _provided_sources(twin, schema, contexts, target, assets, payloads, now):
    from vmware_harden.security_sources import SourceContractError, bind_source, parse_source

    if payloads is None:
        return {}, []
    if type(payloads) is not list:
        raise SecurityReportError(
            "Historical sources must be an explicit list of versioned records."
        )
    bindings, summaries, ambiguous = {}, [], set()
    for index, payload in enumerate(payloads):
        try:
            source = parse_source(payload)
            sid = source["snapshot_id"]
            if sid not in contexts:
                raise SourceContractError("source_snapshot_not_selected")
            snapshot = contexts[sid]
            hashes, kinds = {}, {}
            for node in assets:
                kind, state, valid = _state(twin, schema, sid, node, target)
                kinds[node] = kind
                hashes[node] = (
                    hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
                    if kind and valid
                    else None
                )
            bound, gaps = bind_source(
                source,
                target=target,
                snapshot_id=sid,
                snapshot=snapshot,
                state_hashes=hashes,
                evaluated_at=now,
            )
            for node, value in list(bound.items()):
                identity = value["asset"]["identity"]
                if identity is not None:
                    expected = _ENTITY_TYPES.get(kinds.get(node))
                    if expected is None or identity["entity_type"] != expected:
                        bound.pop(node)
                        gaps.append(
                            {
                                "asset_id": node,
                                "reason_code": "source_asset_kind_unknown"
                                if expected is None
                                else "source_asset_kind_incompatible",
                            }
                        )
            for node, value in bound.items():
                key = (sid, node)
                if key in bindings:
                    ambiguous.add(key)
                bindings[key] = value
            summaries.append(
                {
                    "input_index": index,
                    "source_id": source["source_id"],
                    "status": "provided" if bound else "unknown",
                    "bound_asset_count": len(bound),
                    "scope": source["scope"],
                    "current_effective": "unknown",
                    "binding_gaps": _public(gaps),
                }
            )
        except SourceContractError as exc:
            summaries.append(
                {
                    "input_index": index,
                    "status": "unknown",
                    "reason_code": exc.code,
                    "scope": "provided_unverified_historical",
                    "current_effective": "unknown",
                }
            )
    for key in ambiguous:
        bindings.pop(key, None)
    if ambiguous:
        summaries.append(
            {
                "status": "unknown",
                "reason_code": "ambiguous_source_bindings",
                "asset_count": len(ambiguous),
            }
        )
    return bindings, summaries


def _comparison(twin, schema, contexts, before, after, target, assets, now, max_age, bindings):
    from vmware_harden.care_report import care_report
    from vmware_harden.security_sources import identity_comparison

    try:
        original = care_report(
            twin,
            before,
            after,
            target=target,
            asset_ids=assets,
            evaluated_at=now,
            max_age_hours=max_age,
        )
    except (ValueError, TypeError, KeyError, duckdb.Error):
        return {
            "scope": "provided_unverified_historical",
            "current_effective": "unknown",
            "reason_code": "legacy_comparison_unavailable_or_time_incompatible",
            "original_care": None,
            "changes": [],
        }
    old_outcomes, new_outcomes = [_outcomes(twin, schema, sid) for sid in [before, after]]

    def fingerprint(rows, baseline, rule):
        selected = [r for r in rows if r["baseline"] == baseline and r["rule"] == rule]
        value = selected[0]["meta"].get("rule_fingerprint") if len(selected) == 1 else None
        return value.lower() if type(value) is str and _FINGERPRINT.fullmatch(value) else None

    changes = []
    for row in original["changes"]:
        node_candidates = [node for node in assets if sanitize(node) == row["node_id"]]
        rule_candidates = {
            (r["baseline"], r["rule"])
            for r in old_outcomes + new_outcomes
            if sanitize(r["baseline"]) == row["baseline_id"]
            and sanitize(r["rule"]) == row["rule_id"]
        }
        correlated = len(node_candidates) == len(rule_candidates) == 1
        node = node_candidates[0] if len(node_candidates) == 1 else None
        baseline, rule = next(iter(rule_candidates)) if len(rule_candidates) == 1 else (None, None)
        source_a, source_b = bindings.get((before, node)), bindings.get((after, node))
        relation = identity_comparison(
            source_a["asset"]["identity"] if source_a else None,
            source_b["asset"]["identity"] if source_b else None,
        )
        fa, fb = (
            fingerprint(old_outcomes, baseline, rule),
            fingerprint(new_outcomes, baseline, rule),
        )
        rule_relation = "unknown" if not fa or not fb else "same" if fa == fb else "changed"
        time_ok = (
            contexts[before]["time_basis"] == contexts[after]["time_basis"] == "utc_naive"
            and contexts[after]["freshness"] == "fresh"
            and contexts[before]["finished_at_utc"] <= contexts[after]["started_at_utc"]
        )
        compatible = (
            correlated
            and relation == "same_provided_identity"
            and rule_relation == "same"
            and time_ok
        )
        qualified = row["change"] in {"resolved", "new", "persistent"}
        changes.append(
            {
                "node_id": _safe(row["node_id"]),
                "node_identity": _identity(target, node) if node is not None else None,
                "baseline_id": _safe(row["baseline_id"]),
                "rule_id": _safe(row["rule_id"]),
                "correlation_reason": None
                if correlated
                else "legacy_display_identity_ambiguous_or_missing",
                "change": row["change"] + "_in_provided_history"
                if compatible and qualified
                else "unknown",
                "identity_relation": relation,
                "rule_fingerprint_relation": rule_relation,
                "time_relation": "ordered_fresh_recorded_windows"
                if time_ok
                else "unknown_or_incompatible",
                "scope": "provided_unverified_historical",
                "current_effective": "unknown",
            }
        )
    # Keep original conclusions and locators, not unrestricted historical JSON blobs.
    historical = dict(original)
    historical["changes"] = [
        {k: v for k, v in row.items() if k != "historical_evidence"} for row in original["changes"]
    ]
    historical["scope"] = "legacy_care_historical_conclusions"
    return {
        "scope": "provided_unverified_historical",
        "current_effective": "unknown",
        "original_care": _public(historical),
        "changes": changes,
        "limits": [
            "Data compatibility of provided records; no live remediation "
            "or authenticated source claim"
        ],
    }


def security_report(
    twin,
    snapshot_id,
    *,
    target,
    asset_ids,
    evaluated_at=None,
    max_age_hours=168,
    source_reports=None,
    before_snapshot_id=None,
    context_evidence=None,
):
    """Project recorded rule/node evidence; no rule evaluation, collection or migration."""
    if (
        type(target) is not str
        or not target
        or type(snapshot_id) is not str
        or not snapshot_id
        or type(asset_ids) is not list
        or not asset_ids
        or any(type(n) is not str or not n for n in asset_ids)
        or len(set(asset_ids)) != len(asset_ids)
    ):
        raise SecurityReportError(
            "Select an exact target, snapshot and distinct nonempty asset IDs."
        )
    if type(max_age_hours) is not int or max_age_hours <= 0:
        raise SecurityReportError("Use a positive evidence freshness interval.")
    now = _aware(datetime.now(timezone.utc) if evaluated_at is None else evaluated_at)
    schema = _schema(twin)
    snapshot, failed = _snapshot(twin, schema, snapshot_id, target, now, max_age_hours)
    contexts = {snapshot_id: snapshot}
    if before_snapshot_id is not None:
        if (
            type(before_snapshot_id) is not str
            or not before_snapshot_id
            or before_snapshot_id == snapshot_id
        ):
            raise SecurityReportError("Select a distinct explicit earlier snapshot for comparison.")
        contexts[before_snapshot_id], _ = _snapshot(
            twin, schema, before_snapshot_id, target, now, max_age_hours
        )
    bindings, source_summaries = _provided_sources(
        twin, schema, contexts, target, asset_ids, source_reports, now
    )
    outcomes = _outcomes(twin, schema, snapshot_id)
    coverage = coverage_for(twin, snapshot_id)
    coverage_data = coverage.as_dict()
    # The legacy helper consults mutable nodes.attrs, not selected node_state.
    coverage_data["unmeasured_nodes"] = None
    coverage_data["unmeasured_nodes_reason"] = (
        "historical_measurement_not_available_in_legacy_summary"
    )
    from vmware_harden.security_context import context_reports

    try:
        projected_context = context_reports(
            context_evidence, target=target, snapshot=snapshot, evaluated_at=now
        )
    except ValueError:
        raise SecurityReportError("Context reports must be an explicit list.") from None
    catalog = _catalog(now)
    gaps = {}
    if schema["rule_node_gap"]:
        gaps = {
            (base, rule, node): {
                "missing_attributes": _safe(missing),
                "source_record": _safe(record),
            }
            for base, rule, node, missing, record in twin.conn.execute(
                "SELECT baseline_id,rule_id,node_id,missing_attributes,id "
                "FROM rule_node_gap WHERE snapshot_id=?",
                [snapshot_id],
            ).fetchall()
        }
    violations = {}
    advisory_rows = {}
    if schema["violation"]:
        for baseline, rule, node, record, severity, evidence in twin.conn.execute(
            "SELECT baseline_id,rule_id,node_id,id,severity,evidence "
            "FROM violation WHERE snapshot_id=?",
            [snapshot_id],
        ).fetchall():
            violations.setdefault((baseline, rule, node), []).append(
                {
                    "record_id": _safe(record),
                    "record_identity": _identity(snapshot_id, record),
                    "severity": _safe(severity),
                }
            )
            try:
                raw = json.loads(evidence)
            except (ValueError, TypeError):
                raw = None
            if type(raw) is dict:
                recorded = raw.get("status")
                recorded = (
                    recorded if type(recorded) is str and recorded == "affected" else "unknown"
                )
                day = raw.get("catalog_as_of")
                day = day if type(day) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) else None
                advisory_rows.setdefault((baseline, rule, node), []).append(
                    {
                        "record_id": _safe(record),
                        "record_identity": _identity(snapshot_id, record),
                        "recorded_status": recorded,
                        "catalog_as_of": day,
                        "scope": "historical_violation_record",
                        "current_effective": "unknown",
                    }
                )
    duplicate_keys = set()
    seen_keys = set()
    for row in outcomes:
        key = (row["baseline"], row["rule"])
        if key in seen_keys:
            duplicate_keys.add(key)
        seen_keys.add(key)
    counts = dict.fromkeys(["pass", "fail", "unknown", "not_applicable"], 0)
    assets = []
    for index, node in enumerate(asset_ids):
        kind, state, valid = _state(twin, schema, snapshot_id, node, target)
        observed = kind is not None
        reasons = []
        if not observed:
            reasons.append("asset_not_observed_for_target")
        elif not valid:
            reasons.append("snapshot_state_integrity_unknown")
        if snapshot["time_basis"] == "unknown":
            reasons.append(snapshot["time_reason"])
        if snapshot["status"] != "completed":
            reasons.append("snapshot_incomplete_or_failed")
        if snapshot["covered_types"] is None or failed is None:
            reasons.append("collection_coverage_unknown")
        elif kind not in snapshot["covered_types"]:
            reasons.append("asset_type_not_collected")
        if any(kind in f.get("node_types", []) for f in failed or []):
            reasons.append("collection_failed_or_denied")
        if state and "measured" in state and type(state["measured"]) is not bool:
            reasons.append("asset_measurement_marker_invalid")
        elif state and state.get("measured") is False:
            reasons.append("asset_not_measured")
        checks = []
        historical_advisories = []
        supplied = bindings.get((snapshot_id, node))
        for original in outcomes:
            meta = original["meta"]
            key = (original["baseline"], original["rule"], node)
            if observed and meta.get("fact_kind") == "exposure":
                historical_advisories.extend(advisory_rows.get(key, []))
            fingerprint = meta.get("rule_fingerprint")
            judged = meta.get("judged_node_ids")
            reason = reasons[0] if reasons else None
            if (original["baseline"], original["rule"]) in duplicate_keys:
                reason = reason or "multiple_rule_outcomes"
            if original["outcome"] != "evaluated":
                reason = reason or "rule_undetermined_or_unsupported"
            elif meta.get("fact_kind") != "baseline":
                reason = reason or "advisory_verdict_not_a_baseline_result"
            elif type(fingerprint) is not str or not _FINGERPRINT.fullmatch(fingerprint):
                reason = reason or "rule_fingerprint_unknown"
            elif key in gaps:
                reason = reason or "node_data_gap"
            elif type(judged) is not list or node not in judged:
                reason = reason or "asset_not_recorded_as_judged"
            elif type(original["nodes_in_scope"]) is not int or original["nodes_in_scope"] < 1:
                reason = reason or "legacy_node_scope_unknown"
            status = "unknown" if reason else "fail" if key in violations else "pass"
            original_status = status
            status_scope = "historical_snapshot_records"
            applicability = (
                supplied["asset"]["not_applicable_rules"].get(key[:2]) if supplied else None
            )
            applicability_ref = None
            if applicability and not reasons and key[:2] not in duplicate_keys:
                matched_rule = (
                    type(fingerprint) is str
                    and _FINGERPRINT.fullmatch(fingerprint)
                    and fingerprint.lower() == applicability["rule_fingerprint"]
                    and meta.get("fact_kind") == "baseline"
                )
                if matched_rule:
                    if key in violations:
                        status, reason = "unknown", "applicability_conflicts_with_recorded_finding"
                    else:
                        status, reason = (
                            "not_applicable",
                            "explicit_provided_historical_applicability",
                        )
                    status_scope = "provided_unverified_historical"
                    applicability_ref = {"source_id": supplied["source_id"], **applicability}
            checks.append(
                {
                    "baseline_id": _safe(original["baseline"]),
                    "rule_id": _safe(original["rule"]),
                    "status": status,
                    "status_scope": status_scope,
                    "original_projection_status": original_status,
                    "provided_applicability": applicability_ref,
                    "reason_code": reason,
                    "node_gap": gaps.get(key),
                    "original_outcome": _safe(original["outcome"]),
                    "original_reason": _safe(original["reason"]) if original["reason"] else None,
                    "rule_fingerprint": fingerprint.lower()
                    if type(fingerprint) is str and _FINGERPRINT.fullmatch(fingerprint)
                    else None,
                    "historical_baseline_version": None,
                    "historical_baseline_maturity": "unknown",
                    "baseline_metadata_reason": "not_persisted_in_rule_outcome",
                    "source_record": _safe(original["id"]),
                    "source_record_identity": _identity(snapshot_id, original["id"]),
                    "findings": violations.get(key, []) if observed else [],
                }
            )
        status = (
            "fail"
            if any(c["status"] == "fail" for c in checks)
            else "not_applicable"
            if checks and all(c["status"] == "not_applicable" for c in checks)
            else "pass"
            if checks and all(c["status"] in {"pass", "not_applicable"} for c in checks)
            else "unknown"
        )
        counts[status] += 1
        baseline = None
        if status in {"pass", "fail", "not_applicable"}:
            baseline = {
                "status": status,
                "verified": True,
                "source_health": "ok",
                "source": "selected_twin_snapshot",
                "observed_at": snapshot["finished_at_utc"],
            }
        facts = four_facts("unknown", catalog, baseline=baseline)["facts"]
        for fact in facts.values():
            fact["scope"] = "historical_selected_snapshot"
        if any(c["status_scope"] == "provided_unverified_historical" for c in checks):
            facts["baseline"]["scope"] = "provided_unverified_historical"
            facts["baseline"]["current_effective"] = "unknown"
        assets.append(
            {
                "requested_index": index,
                "id": _safe(node),
                "observed": observed,
                "identity": {
                    "scheme": "target-local-node-id-sha256-v1",
                    "value": _identity(target, node),
                    "scope": "within_selected_twin",
                    "cross_run_status": "unknown",
                    "reason_code": "authoritative_vcenter_object_identity_not_recorded",
                },
                "baseline_status": status,
                "reasons": reasons,
                "checks": checks,
                "facts": facts,
                "historical_advisory_records": historical_advisories,
                "advisory_nonaffected_subtype": "unknown",
                "advisory_nonaffected_reason": "per_node_nonaffected_verdict_not_persisted",
            }
        )
    return {
        "schema_version": 1,
        "kind": "security_posture_report",
        "report_id": str(uuid4()),
        "generated_at_utc": now.isoformat(),
        "scope": "historical_selected_snapshot",
        "current_effective": "unknown",
        "target": _safe(target),
        "target_identity": _identity(target),
        "snapshot": snapshot,
        "selected_coverage": {
            "scope": "explicit_requested_asset_inventory",
            "requested_assets": len(asset_ids),
            "counts": counts,
        },
        "snapshot_coverage": {
            "scope": "whole_snapshot_not_selected_inventory",
            "data": _public(coverage_data),
            "rule_denominator": coverage.total if coverage.tracked else None,
            "rule_denominator_scope": "recorded_outcomes_only",
            "complete_baseline_rule_universe": None,
        },
        "catalog_coverage": _public(catalog),
        "source_inputs": source_summaries,
        "context_reports": projected_context,
        "comparison": _comparison(
            twin,
            schema,
            contexts,
            before_snapshot_id,
            snapshot_id,
            target,
            asset_ids,
            now,
            max_age_hours,
            bindings,
        )
        if before_snapshot_id is not None
        else None,
        "assets": assets,
        "limits": [
            "No current/estate-wide compliance or remediation conclusion",
            "Missing assets are not observed, not deleted or fixed",
        ],
    }


def report_from_file(path, snapshot_id, **kwargs):
    """Open the explicit existing Twin read-only; no DDL or repair path."""
    twin = None
    try:
        path = Path(path).expanduser().resolve()
        if not path.is_file():
            raise SecurityReportError("Select an existing local Twin database file.")
        twin = Twin.open_readonly(path)
        return security_report(twin, snapshot_id, **kwargs)
    except SecurityReportError:
        raise
    except (OSError, ValueError, TypeError, duckdb.Error):
        raise SecurityReportError(
            "Cannot read the selected snapshot; check file, schema, target, IDs and UTC time."
        ) from None
    finally:
        if twin is not None:
            twin.close()
