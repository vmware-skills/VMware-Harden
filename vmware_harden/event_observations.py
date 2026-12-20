"""Local, typed security observations over returned Monitor/Log Insight records."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

from vmware_policy import sanitize

RULE_TYPES = {
    "esx.audit.ssh.enabled": "ssh_enabled",
    "esx.audit.lockdownmode.disabled": "lockdown_disabled",
    "BadUsernameSessionEvent": "failed_login",
    "esx.audit.ssh.session.failed": "failed_login",
    "PermissionAddedEvent": "administrator_authorization",
    "PermissionUpdatedEvent": "administrator_authorization",
}


def _utc(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def _text(value):
    return sanitize(value, 300) if isinstance(value, str) and value else None


def _integer(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    return None


def _boolean(value):
    if type(value) is bool:
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return None


def _normalize(row, source, field_map):
    if source == "monitor":
        kind = row.get("event_type")
        stamp = (
            None
            if row.get("event_time_basis") == "unknown"
            else (row.get("event_time_utc") or row.get("time"))
        )
        identity = row.get("event_id")
        entity = row.get("entity_ref") if isinstance(row.get("entity_ref"), dict) else {}
        details = row.get("event_details") if isinstance(row.get("event_details"), dict) else {}
        username = row.get("username")
        time_basis = "reported_event_created_time"
    else:
        fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
        mapped = {key: fields.get(name) for key, name in field_map.items()}
        kind, identity = mapped.get("event_type"), mapped.get("event_id")
        entity = {"id": mapped.get("entity_id"), "type": mapped.get("entity_type")}
        details = mapped
        username = mapped.get("username")
        stamp = mapped.get("event_time")
        time_basis = "mapped_log_event_time"
        if "event_time" not in field_map:
            milliseconds = row.get("timestamp_ms")
            stamp = None
            if type(milliseconds) is int:
                try:
                    stamp = (
                        datetime.fromtimestamp(milliseconds // 1000, timezone.utc)
                        + timedelta(milliseconds=milliseconds % 1000)
                    ).isoformat()
                except (ValueError, OverflowError, OSError):
                    pass
            time_basis = "log_insight_timestamp_ms"
    if isinstance(kind, str) and kind.startswith("vim.event."):
        kind = kind[len("vim.event.") :]
    event_id = (
        str(identity)
        if type(identity) is int
        else (identity if isinstance(identity, str) and identity else None)
    )
    return {
        "event_type": kind if isinstance(kind, str) else None,
        "source_event_id": event_id,
        "reported_time": stamp if isinstance(stamp, str) else None,
        "event_time_basis": time_basis,
        "entity": {k: _text(entity.get(k)) for k in ("id", "type", "name")},
        "details": {
            "reported_username": _text(username) if username != "N/A" else None,
            "role_id": _integer(details.get("role_id")),
            "previous_role_id": _integer(details.get("previous_role_id")),
            "principal": _text(details.get("principal")),
            "group": _boolean(details.get("group")),
            "peer_ip": _text(details.get("peer_ip")),
            "propagate": _boolean(details.get("propagate")),
            "previous_propagate": _boolean(details.get("previous_propagate")),
        },
    }


def observe_security_events(
    payload, *, source, target, start, end, administrator_role_ids=(), field_map=None
):
    """Match reported facts; history coverage and present security posture stay unknown."""
    begin, finish = _utc(start), _utc(end)
    if source not in {"monitor", "log-insight"} or not isinstance(payload, dict):
        raise ValueError("Expected a supported source and JSON object")
    if (
        not isinstance(target, str)
        or not target.strip()
        or begin is None
        or finish is None
        or begin >= finish
    ):
        raise ValueError("Explicit target and ordered UTC-aware window required")
    reported_target = payload.get("target")
    if isinstance(reported_target, dict):
        reported_target = reported_target.get("name")
        if not isinstance(reported_target, str):
            raise ValueError("Payload target has no reported name")
    if reported_target is not None and reported_target != target:
        raise ValueError("Payload target differs from requested target")
    roles = set(administrator_role_ids)
    if any(type(role) is not int for role in roles):
        raise ValueError("Administrator role IDs must be integers")
    mapping = field_map or {}
    allowed = {
        "event_type",
        "username",
        "event_id",
        "entity_id",
        "entity_type",
        "event_time",
        "role_id",
        "previous_role_id",
        "principal",
        "group",
        "peer_ip",
        "propagate",
        "previous_propagate",
    }
    if not isinstance(mapping, dict) or any(
        k not in allowed or not isinstance(v, str) or not v for k, v in mapping.items()
    ):
        raise ValueError("Invalid explicit Log Insight field mapping")
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    gaps, observations = [], []
    failed = payload.get("ok") is False
    rows = [] if failed else payload.get("items" if source == "monitor" else "events")
    if not isinstance(rows, list):
        raise ValueError("Source result has no event list")
    if failed:
        gaps.append({"code": "upstream_error"})
    if payload.get("read_truncated") is True or payload.get("complete") is False:
        gaps.append({"code": "source_result_incomplete"})
    if source == "log-insight" and not mapping:
        gaps.append({"code": "log_insight_field_mapping_missing"})
    grouped = {}
    for index, raw in enumerate(rows):
        if not isinstance(raw, dict):
            gaps.append({"code": "invalid_event_record", "source_row": index})
            continue
        event = _normalize(raw, source, mapping)
        key = (
            ("id", event["source_event_id"])
            if event["source_event_id"] is not None
            else ("row", index)
        )
        signature = json.dumps(raw, sort_keys=True)
        grouped.setdefault(key, []).append((index, signature, event))
    duplicates = outside = 0
    for key, variants in grouped.items():
        signatures = {v[1] for v in variants}
        if len(signatures) != 1:
            gaps.append(
                {
                    "code": "source_event_id_conflict",
                    "source_event_id": _text(key[1]),
                    "source_rows": [v[0] for v in variants],
                }
            )
            continue
        duplicates += len(variants) - 1
        index, _, event = variants[0]
        reference = {
            "input_sha256": digest,
            "source_row": index,
            "source_event_id": _text(event["source_event_id"]),
        }
        kind = event["event_type"]
        rule = RULE_TYPES.get(kind)
        if rule is None:
            if kind is None:
                gaps.append({"code": "event_type_missing", **reference})
            continue
        when = _utc(event["reported_time"])
        if when is None:
            gaps.append({"code": "event_time_unknown", **reference})
            continue
        if not begin <= when <= finish:
            outside += 1
            continue
        details = event["details"]
        if rule == "administrator_authorization":
            if not roles or details["role_id"] is None:
                gaps.append({"code": "administrator_role_scope_unknown", **reference})
                continue
            if details["role_id"] not in roles:
                continue
            if kind == "PermissionUpdatedEvent" and details["previous_role_id"] is None:
                gaps.append({"code": "previous_permission_scope_unknown", **reference})
                continue
            if (
                kind == "PermissionUpdatedEvent"
                and details["previous_role_id"] == details["role_id"]
            ):
                if details["previous_propagate"] is False and details["propagate"] is True:
                    pass
                elif details["previous_propagate"] is None or details["propagate"] is None:
                    gaps.append({"code": "previous_permission_scope_unknown", **reference})
                    continue
                else:
                    continue
        for name, value in [
            ("source_event_id", event["source_event_id"]),
            ("entity_id", event["entity"]["id"]),
        ]:
            if value is None:
                gaps.append({"code": name + "_missing", **reference})
        if rule == "administrator_authorization" and details["principal"] is None:
            gaps.append({"code": "principal_missing", **reference})
        if rule == "failed_login":
            for field in ("reported_username", "peer_ip"):
                if details[field] is None:
                    gaps.append({"code": field + "_missing", **reference})
        observations.append(
            {
                "rule_id": rule,
                "source": source,
                "target": sanitize(target),
                "source_event_id": _text(event["source_event_id"]),
                "event_type": kind,
                "event_time_utc": when.isoformat(),
                "event_time_basis": event["event_time_basis"],
                "entity": event["entity"],
                "matched_fields": details,
                "security_conclusion": "unknown",
                "reference": reference,
            }
        )
    return {
        "source": source,
        "target": sanitize(target),
        "target_basis": "caller_reported",
        "window": {"start": begin.isoformat(), "end": finish.isoformat(), "bounds": "inclusive"},
        "history_coverage": "unknown",
        "source_complete_flag": payload.get("complete")
        if type(payload.get("complete")) is bool
        else None,
        "source_read_truncated": payload.get("read_truncated")
        if type(payload.get("read_truncated")) is bool
        else None,
        "count_basis": "returned_records_after_known_id_deduplication",
        "returned_records": len(rows),
        "duplicate_rows_removed": duplicates,
        "outside_window_records": outside,
        "observations": observations,
        "distinct_matching_events": (
            len(observations)
            if all(o["source_event_id"] is not None for o in observations)
            else None
        ),
        "events": [
            {
                "time": observation["event_time_utc"],
                "source": "vmware-harden",
                "entity": observation["entity"]["id"] or "target:" + sanitize(target),
                "severity": "unknown",
                "text": "Typed observation: " + observation["rule_id"],
                "upstream_source": source,
                "source_event_id": observation["source_event_id"],
                "event_type": observation["event_type"],
                "rule_id": observation["rule_id"],
                "security_conclusion": "unknown",
                "reference": observation["reference"],
            }
            for observation in observations
        ],
        "gaps": gaps,
        "administrator_role_scope": {"basis": "caller_reported", "ids": sorted(roles)},
        "debug_evidence_args": {
            "source_skill": "vmware-harden",
            "source_tool": "vmware-harden report security-events",
            "query": {
                "upstream_source": source,
                "target": sanitize(target),
                "input_sha256": digest,
                "administrator_role_ids": sorted(roles),
                "field_map": {key: sanitize(value, 300) for key, value in mapping.items()},
            },
            "summary": f"{len(observations)} typed observations; {len(gaps)} explicit gaps",
            "window_start": begin.isoformat(),
            "window_end": finish.isoformat(),
        },
    }
