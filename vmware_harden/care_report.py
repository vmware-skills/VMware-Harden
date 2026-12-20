"""Read-only comparison of explicit snapshots over one caller-selected asset list."""

import json
from datetime import datetime, timezone

from vmware_policy import sanitize


def _time(value):
    if not isinstance(value, datetime):
        value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return (
        value.replace(tzinfo=timezone.utc)
        if value.tzinfo is None
        else value.astimezone(timezone.utc)
    )


def _snapshot(twin, sid, target):
    columns = {
        r[0]
        for r in twin.conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name='snapshots'"
        ).fetchall()
    }
    query = (
        "SELECT target,scan_started_at,scan_finished_at,status,time_basis FROM snapshots WHERE id=?"
        if "time_basis" in columns
        else "SELECT target,scan_started_at,scan_finished_at,status,NULL FROM snapshots WHERE id=?"
    )
    row = twin.conn.execute(query, [sid]).fetchone()
    if row is None or row[0] != target:
        raise ValueError("Snapshot not found for the explicit target")
    known = row[4] == "utc_naive"
    if known and (row[2] is None or _time(row[2]) < _time(row[1])):
        raise ValueError("Snapshot time is incomplete or inconsistent")
    return {
        "id": sid,
        "target": target,
        "started_at": _time(row[1]) if known else None,
        "finished_at": _time(row[2]) if known else None,
        "stored_started_at": str(row[1]) if row[1] is not None else None,
        "stored_finished_at": str(row[2]) if row[2] is not None else None,
        "time_basis": "utc_naive" if known else "unknown",
        "time_unknown_reason": None if known else "No proven UTC basis for both endpoints",
        "status": row[3],
    }


def _load(twin, snapshot):
    sid = snapshot["id"]
    nodes = dict(
        twin.conn.execute(
            "SELECT ns.node_id,n.type FROM node_state ns JOIN nodes n ON "
            "n.id=ns.node_id WHERE ns.snapshot_id=? AND n.target=?",
            [sid, snapshot["target"]],
        ).fetchall()
    )
    outcomes = {}
    columns = {
        r[0]
        for r in twin.conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name='rule_outcome'"
        ).fetchall()
    }
    query = (
        "SELECT baseline_id,rule_id,outcome,reason,comparison_evidence "
        "FROM rule_outcome WHERE snapshot_id=?"
        if "comparison_evidence" in columns
        else "SELECT baseline_id,rule_id,outcome,reason,NULL FROM rule_outcome WHERE snapshot_id=?"
    )
    for baseline, rule, verdict, reason, meta in twin.conn.execute(query, [sid]).fetchall():
        outcomes[(baseline, rule)] = {
            "outcome": verdict,
            "reason": reason,
            "comparison": json.loads(meta) if meta else None,
        }
    risks = {}
    for baseline, rule, node, evidence in twin.conn.execute(
        "SELECT baseline_id,rule_id,node_id,evidence FROM violation WHERE snapshot_id=?", [sid]
    ).fetchall():
        risks.setdefault((baseline, rule, node), []).append(
            json.loads(evidence) if evidence else {}
        )
    _, failed = twin.collection_record(sid)
    gaps = twin.conn.execute(
        "SELECT baseline_id,rule_id,node_id,missing_attributes FROM r"
        "ule_node_gap WHERE snapshot_id=?",
        [sid],
    ).fetchall()
    return {"nodes": nodes, "outcomes": outcomes, "risks": risks, "failed": failed, "gaps": gaps}


def care_report(twin, before, after, *, target, asset_ids, evaluated_at, max_age_hours=168):
    """Compare baseline findings; absent measurement never supplies a passing verdict."""
    assets = sorted(set(asset_ids))
    if not target or not assets or any(not isinstance(a, str) or not a for a in assets):
        raise ValueError("Explicit target and nonempty stable asset IDs are required")
    if max_age_hours <= 0:
        raise ValueError("max_age_hours must be positive")
    now = _time(evaluated_at)
    a, b = [_snapshot(twin, sid, target) for sid in (before, after)]
    times_known = a["time_basis"] == b["time_basis"] == "utc_naive"
    future = any(s["finished_at"] is not None and s["finished_at"] > now for s in (a, b))
    if before == after or future or (times_known and a["finished_at"] > b["started_at"]):
        raise ValueError("Snapshot time order overlaps or lies in the future")
    old, new = _load(twin, a), _load(twin, b)

    def judged(data, key):
        outcome = data["outcomes"].get(key[:2], {})
        meta = outcome.get("comparison") or {}
        return outcome.get("outcome") == "evaluated" and key[2] in meta.get("judged_node_ids", [])

    def coverage(snapshot, data):
        counts = dict.fromkeys(
            ("fresh", "unscanned", "expired", "collection_failed", "time_unknown"), 0
        )
        rows = []
        failed_types = {kind for f in data["failed"] for kind in f.get("node_types", [])}
        for node in assets:
            kind = data["nodes"].get(node) or old["nodes"].get(node) or new["nodes"].get(node)
            node_keys = [(*key, node) for key in data["outcomes"]]
            if snapshot["time_basis"] == "unknown":
                state = "time_unknown"
            elif snapshot["status"] == "failed" or kind in failed_types:
                state = "collection_failed"
            elif node not in data["nodes"] or not any(judged(data, key) for key in node_keys):
                state = "unscanned"
            elif (now - snapshot["finished_at"]).total_seconds() > max_age_hours * 3600:
                state = "expired"
            else:
                state = "fresh"
            counts[state] += 1
            rows.append({"node_id": sanitize(node), "status": state, "snapshot_id": snapshot["id"]})
        return {
            "denominator": len(assets),
            "counts": counts,
            "assets": rows,
            "undetermined_rules": [
                {
                    "baseline_id": sanitize(key[0]),
                    "rule_id": sanitize(key[1]),
                    "reason": sanitize(str(outcome.get("reason") or "Unknown rule coverage")),
                }
                for key, outcome in sorted(data["outcomes"].items())
                if outcome["outcome"] != "evaluated"
            ],
            "node_gaps": [
                {
                    "baseline_id": sanitize(base),
                    "rule_id": sanitize(rule),
                    "node_id": sanitize(node),
                    "missing_attributes": sanitize(missing),
                }
                for base, rule, node, missing in sorted(data["gaps"])
                if node in assets
            ],
        }

    current = coverage(b, new)
    fresh = {node for node, row in zip(assets, current["assets"]) if row["status"] == "fresh"}
    changes = []
    for key in sorted(set(old["risks"]) | set(new["risks"])):
        if key[2] not in assets:
            continue
        om = old["outcomes"].get(key[:2], {}).get("comparison") or {}
        nm = new["outcomes"].get(key[:2], {}).get("comparison") or {}
        same_rule = bool(om.get("rule_fingerprint")) and om.get("rule_fingerprint") == nm.get(
            "rule_fingerprint"
        )
        comparable = (
            times_known and same_rule and judged(old, key) and judged(new, key) and key[2] in fresh
        )
        state, reason = "undetermined", "missing_rule_identity_or_measurement"
        if not times_known:
            reason = "snapshot_time_basis_unknown"
        elif key[2] not in new["nodes"]:
            reason = "asset_not_observed_in_current_snapshot"
        elif not same_rule:
            reason = "rule_changed_or_identity_unknown"
        elif comparable:
            state = (
                "persistent"
                if key in old["risks"] and key in new["risks"]
                else ("new" if key in new["risks"] else "resolved")
            )
            reason = "comparable_baseline_observations"

        def fact(status="unknown", reason="No independent evidence"):
            return {
                "status": status,
                "source": f"twin:{after}" if status != "unknown" else None,
                "observed_at": b["finished_at"].isoformat() if status != "unknown" else None,
                "source_health": "ok" if comparable else "unknown",
                "unknown_reason": reason,
            }

        changes.append(
            {
                "baseline_id": sanitize(key[0]),
                "rule_id": sanitize(key[1]),
                "node_id": sanitize(key[2]),
                "change": state,
                "reason": reason,
                "facts": {
                    "exposure": fact(),
                    "mitigation": fact(),
                    "patch": fact(),
                    "baseline": fact("fail" if key in new["risks"] else "pass", None)
                    if comparable and nm.get("fact_kind") == "baseline"
                    else fact(),
                },
                "historical_evidence": {
                    label: sanitize(json.dumps(data["risks"][key], default=str))
                    if key in data["risks"]
                    else None
                    for label, data in [("previous", old), ("current", new)]
                },
            }
        )
    return {
        "target": sanitize(target),
        "before": {
            **a,
            "started_at": a["started_at"].isoformat() if a["started_at"] else None,
            "finished_at": a["finished_at"].isoformat() if a["finished_at"] else None,
        },
        "after": {
            **b,
            "started_at": b["started_at"].isoformat() if b["started_at"] else None,
            "finished_at": b["finished_at"].isoformat() if b["finished_at"] else None,
        },
        "evaluated_at": now.isoformat(),
        "max_age_hours": max_age_hours,
        "inventory": {
            "observed_added": sorted((set(new["nodes"]) - set(old["nodes"])) & set(assets)),
            "not_observed_now": sorted((set(old["nodes"]) - set(new["nodes"])) & set(assets)),
        },
        "coverage": {"previous": coverage(a, old), "current": current},
        "changes": changes,
    }
