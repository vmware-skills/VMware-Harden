"""Small projections of serialized MVP1/2 reports; no file references are followed."""

import re
from datetime import datetime, timezone
from uuid import UUID

from vmware_policy import sanitize
from vmware_policy._redaction import _redact_secrets_text

_STATUSES = {"pass", "fail", "unknown", "not_applicable", "error"}
_PRIVILEGE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+")
_HEX = re.compile(r"[0-9a-f]{64}")


def _safe(value):
    return sanitize(_redact_secrets_text(str(value)), 200)


def context_reports(values, *, target, snapshot, evaluated_at):
    if values is None:
        return []
    if type(values) is not list:
        raise ValueError("Context reports must be an explicit list.")
    out = []
    for index, payload in enumerate(values):
        row = {
            "input_index": index,
            "scope": "provided_unverified_historical",
            "current_effective": "unknown",
            "asset_association": "unknown",
            "status": "unknown",
        }
        out.append(row)
        if (
            type(payload) is not dict
            or type(payload.get("schema_version")) is not int
            or payload["schema_version"] != 1
        ):
            row["reason_code"] = "unsupported_context_schema"
            continue
        kind = payload.get("kind")
        row["kind"] = (
            kind
            if type(kind) is str
            and kind in {"deployment_security_report", "permission_exposure_report"}
            else None
        )
        if row["kind"] is None:
            row["reason_code"] = "unsupported_context_kind"
            continue
        try:
            row["source_report_id"] = str(UUID(payload["report_id"]))
            field = (
                "generated_at_utc" if kind == "deployment_security_report" else "observed_at_utc"
            )
            time = datetime.fromisoformat(payload[field].replace("Z", "+00:00"))
            if time.tzinfo is None or time.utcoffset() is None or time > evaluated_at:
                raise ValueError
            row["report_time_utc"] = time.astimezone(timezone.utc).isoformat()
            start, end = snapshot["started_at_utc"], snapshot["finished_at_utc"]
            row["report_time_relation_to_snapshot"] = (
                "unknown"
                if not start or not end
                else (
                    "within_recorded_window"
                    if datetime.fromisoformat(start) <= time <= datetime.fromisoformat(end)
                    else "outside_recorded_window"
                )
            )
            if kind == "deployment_security_report":
                checks = payload["checks"]
                if type(checks) is not list:
                    raise ValueError
                selected = []
                for check in checks:
                    if (
                        type(check) is not dict
                        or type(check.get("id")) is not str
                        or check.get("status") not in _STATUSES
                    ):
                        raise ValueError
                    selected.append(
                        {
                            "id": _safe(check["id"]),
                            "historical_status": check["status"],
                            "status_scope": "provided_unverified_historical",
                        }
                    )
                row["checks"] = selected
                row["original_report_status"] = (
                    payload.get("report_status")
                    if payload.get("report_status") in _STATUSES
                    else "unknown"
                )
                row["status"] = "provided"
            else:
                binding = payload["binding"]
                if type(binding) is not dict or binding.get("target") != target:
                    row["reason_code"] = "context_target_mismatch"
                    continue
                privileges = payload["effective_access"]["privileges"]
                if type(privileges) is not dict or any(
                    type(k) is not str
                    or not _PRIVILEGE.fullmatch(k)
                    or v not in {"granted_on_entity", "not_granted_on_entity", "unknown"}
                    for k, v in privileges.items()
                ):
                    raise ValueError
                entity = binding["entity"]
                if (
                    type(entity) is not dict
                    or type(entity.get("type")) is not str
                    or entity["type"]
                    not in {
                        "Folder",
                        "Datacenter",
                        "ComputeResource",
                        "ClusterComputeResource",
                        "ResourcePool",
                        "HostSystem",
                        "VirtualMachine",
                        "Datastore",
                        "Network",
                        "DistributedVirtualSwitch",
                        "DistributedVirtualPortgroup",
                    }
                    or type(entity.get("id")) is not str
                    or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]*", entity["id"])
                ):
                    raise ValueError
                row["binding"] = {
                    "vcenter_instance_uuid": str(UUID(binding["vcenter_instance_uuid"])),
                    "entity": {
                        "type": _safe(binding["entity"]["type"]),
                        "id": _safe(binding["entity"]["id"]),
                    },
                }
                subject = binding.get("subject_identity")
                if (
                    type(subject) is dict
                    and subject.get("scheme") == "vcenter-uuid-userName-sha256-v1"
                    and type(subject.get("value")) is str
                    and _HEX.fullmatch(subject["value"])
                ):
                    row["binding"]["subject_identity"] = {
                        "scheme": subject["scheme"],
                        "value": subject["value"],
                    }
                row["historical_privileges"] = dict(privileges)
                row["status"] = "provided"
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            row.update(status="unknown", reason_code="invalid_context_report")
    return out
