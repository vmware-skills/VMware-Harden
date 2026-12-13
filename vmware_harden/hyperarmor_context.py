"""Pure projections for an unverified HyperArmor deployment summary.

The input is a local JSON summary produced by vmware-monitor. Nothing here
reads vCenter, the network or the Twin database. Fleet counts are context
only: they never become asset facts, compliance verdicts or evidence that a
mitigation is in place.
"""

from __future__ import annotations

import re
from datetime import datetime

_TARGET_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_ROLLOUT_KEYS = ("installed", "notInstalled", "unknown", "queryFailed")
_ENROLLMENT_KEYS = ("enrolled", "pending", "failed", "notEnrolled")
_FRESHNESS_VALUES = ("fresh", "stale", "unknown")


def _timestamp(value: object) -> str:
    """Return the original timestamp only when it is an aware ISO value."""
    if not isinstance(value, str):
        raise ValueError("invalid deployment summary")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid deployment summary") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("invalid deployment summary")
    return value


def _count(obj: object, key: str) -> int:
    value = obj.get(key) if isinstance(obj, dict) else None
    # bool is an int subclass; deployment counts must be real integers.
    if type(value) is not int or value < 0:
        raise ValueError("invalid deployment summary")
    return value


def project(payload: object) -> dict[str, object]:
    """Validate and project the counts of one deployment summary.

    Every group must add up to the reported hypervisor total. Unknown or
    unreadable values are rejected rather than defaulted, so callers never
    mistake a gap for a count of zero.
    """
    if not isinstance(payload, dict):
        raise ValueError("invalid deployment summary")
    totals = payload.get("totals")
    if not isinstance(totals, dict):
        raise ValueError("invalid deployment summary")
    total = _count(totals, "hypervisors")
    rollout = totals.get("agentRollout")
    enrollment = totals.get("enrollment")
    inventory = totals.get("inventory")
    rollout_counts = {key: _count(rollout, key) for key in _ROLLOUT_KEYS}
    enrollment_counts = {key: _count(enrollment, key) for key in _ENROLLMENT_KEYS}
    if sum(rollout_counts.values()) != total or sum(enrollment_counts.values()) != total:
        raise ValueError("invalid deployment summary")
    as_of = payload.get("asOf")
    observed = inventory.get("lastObservedAt") if isinstance(inventory, dict) else None
    if (
        not isinstance(as_of, str)
        or not as_of
        or (observed is not None and not isinstance(observed, str))
    ):
        raise ValueError("invalid deployment summary")
    _timestamp(as_of)
    if observed is not None:
        _timestamp(observed)
    return {
        "asOf": as_of,
        "inventoryFreshnessMinutes": _count(payload, "inventoryFreshnessMinutes"),
        "totals": {
            "hypervisors": total,
            "agentRollout": rollout_counts,
            "enrollment": enrollment_counts,
            "inventory": {
                "stale": _count(inventory, "stale"),
                "lastObservedAt": observed,
            },
        },
        "outOfScopeHypervisors": _count(payload, "outOfScopeHypervisors"),
        "staleInventoryExcluded": _count(payload, "staleInventoryExcluded"),
    }


def context_from_monitor(value: object) -> dict[str, object]:
    """Treat a Monitor summary as unverified fleet context, never asset evidence."""
    if not isinstance(value, dict) or not isinstance(value.get("source"), dict):
        raise ValueError("invalid HyperArmor context")
    source = value["source"]
    alias = source.get("target")
    if (
        source.get("kind") != "hyperarmor_deployment_summary"
        or not isinstance(alias, str)
        or _TARGET_PATTERN.fullmatch(alias) is None
    ):
        raise ValueError("invalid HyperArmor context")
    observed = _timestamp(value.get("observedAt"))
    age = value.get("summaryAgeSeconds")
    if age is not None and (type(age) is not int or age < 0):
        raise ValueError("invalid HyperArmor context")
    freshness = value.get("summaryFreshness")
    if freshness not in _FRESHNESS_VALUES:
        raise ValueError("invalid HyperArmor context")
    return {
        "source": {
            "kind": "hyperarmor_deployment_summary",
            "target": alias,
            "verification": "unverified_input",
        },
        "observedAt": observed,
        "summaryAgeSeconds": age,
        "summaryFreshness": freshness,
        "summary": project(value.get("summary")),
    }


def posture_with_context(value: object) -> dict[str, object]:
    """Attach unverified fleet context to a posture record with unknown facts."""
    from vmware_harden.advisories.catalog import load_catalog
    from vmware_harden.posture import catalog_coverage, report_posture

    record = report_posture({}, catalog_coverage(load_catalog()))
    record["hyperarmor_context"] = context_from_monitor(value)
    return record
