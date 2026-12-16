"""Local snapshot projections of raw component evidence; no remote access."""

import json
from typing import Any

from vmware_policy import sanitize

from vmware_harden.tools_mapping import tools_release_mapping

#: Reported when snapshot state carries no reasons of its own. Kept as the
#: projection's own disclaimer so a tampered or older state cannot turn an
#: evidence record into a verdict.
_NO_RECORDED_GAPS = (
    "Tools evidence is raw observation; release/platform/architecture and "
    "the current CVE verdict remain unknown"
)


def _scan_finish(value: Any) -> str | None:
    """Snapshot scan-finish time as text; never a guest observation time."""
    if value is None:
        return None
    text = value.isoformat() if hasattr(value, "isoformat") else str(value)
    return sanitize(text)


def tools_for_node(twin: Any, snapshot_id: str, node_id: str | None) -> dict | None:
    """Read this snapshot's VM state, never the mutable nodes.attrs/latest scan.

    This is evidence attached to a reported node, not estate-wide Tools coverage.
    All report depths retain the same unknown verdict. Catalog mapping is separate.
    ``collection_completed_at`` is when the scan finished, not when the guest was
    observed; the guest time stays unavailable. Both it and the snapshot identity
    are derived here rather than stored, so an unchanged VM does not drift.
    """
    if not node_id:
        return None
    row = twin.conn.execute(
        "SELECT ns.state_json, s.target, s.scan_finished_at "
        "FROM node_state ns JOIN nodes n ON n.id = ns.node_id "
        "JOIN snapshots s ON s.id = ns.snapshot_id "
        "WHERE ns.snapshot_id = ? AND ns.node_id = ? AND n.type = 'vm'",
        [snapshot_id, node_id],
    ).fetchone()
    if not row:
        return None
    try:
        state = json.loads(row[0])
    except (TypeError, ValueError):
        state = {}
    evidence = state.get("tools_evidence") if isinstance(state, dict) else None
    if not isinstance(evidence, dict):
        evidence = {}

    def text(key: str) -> str | None:
        value = evidence.get(key)
        return sanitize(value) if isinstance(value, str) and len(value) <= 128 else None

    reasons = evidence.get("unknown_reasons")
    reasons = (
        [sanitize(v[:256]) for v in reasons[:8] if isinstance(v, str)]
        if isinstance(reasons, list)
        else []
    )
    return {
        "target": sanitize(row[1]),
        "node_id": sanitize(node_id),
        "snapshot_id": sanitize(snapshot_id),
        "source": "vSphere GuestInfo" if evidence.get("source") == "vSphere GuestInfo" else None,
        "raw_version": text("raw_version"),
        "mapping": tools_release_mapping(text("raw_version")),
        "running_status": text("running_status"),
        "guest_id": text("guest_id"),
        "collection_completed_at": _scan_finish(row[2]),
        "source_observed_at": None,
        "release_version": None,
        "platform": None,
        "architecture": None,
        "source_health": "unknown",
        "current_verdict": "unknown",
        "unknown_reasons": (
            reasons or [_NO_RECORDED_GAPS]
            if evidence
            else ["Tools evidence not collected in this snapshot"]
        ),
    }
