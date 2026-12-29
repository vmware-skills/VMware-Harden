"""Closed historical evidence claims; parsing never attests a live device or process."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from uuid import UUID

_HEX = re.compile(r"[0-9a-fA-F]{64}")
_REF = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}")
_MOID = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")
_TYPES = {
    "VirtualMachine",
    "HostSystem",
    "Folder",
    "Datacenter",
    "ClusterComputeResource",
    "ComputeResource",
    "Datastore",
    "ResourcePool",
    "Network",
}
_BASES = {
    "platform_outside_rule_applicability",
    "object_kind_outside_rule_applicability",
    "version_outside_rule_applicability",
    "explicit_source_applicability",
}


class SourceContractError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(
            "Invalid historical evidence contract; check version, fields and bindings."
        )


def _object(value, required, optional=()):
    if (
        type(value) is not dict
        or not set(required) <= value.keys()
        or value.keys() - set(required) - set(optional)
    ):
        raise SourceContractError("invalid_source_fields")


def _text(value):
    if type(value) is not str or not value:
        raise SourceContractError("missing_source_identifier")
    return value


def _reference(value):
    if type(value) is not str or not _REF.fullmatch(value):
        raise SourceContractError("invalid_source_reference")
    return value


def _hex(value):
    if type(value) is not str or not _HEX.fullmatch(value):
        raise SourceContractError("invalid_source_fingerprint")
    return value.lower()


def _time(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, AttributeError, OverflowError):
        raise SourceContractError("source_time_requires_timezone") from None


def _identity(value):
    if value is None:
        return None
    _object(value, {"vcenter_instance_uuid", "entity_type", "entity_id"}, {"vm_instance_uuid"})
    if (
        type(value["entity_type"]) is not str
        or value["entity_type"] not in _TYPES
        or type(value["entity_id"]) is not str
        or not _MOID.fullmatch(value["entity_id"])
    ):
        raise SourceContractError("invalid_typed_object_identity")
    try:
        result = {
            "vcenter_instance_uuid": str(UUID(value["vcenter_instance_uuid"])),
            "entity_type": value["entity_type"],
            "entity_id": value["entity_id"],
        }
        if value["entity_type"] == "VirtualMachine":
            result["vm_instance_uuid"] = str(UUID(value["vm_instance_uuid"]))
        elif value.get("vm_instance_uuid") is not None:
            result["vm_instance_uuid"] = str(UUID(value["vm_instance_uuid"]))
        return result
    except (KeyError, TypeError, ValueError, AttributeError):
        raise SourceContractError("incomplete_stable_asset_identity") from None


def parse_source(payload):
    """Shape/binding data only: no input flag can set trusted/current/effective."""
    _object(
        payload,
        {
            "schema_version",
            "kind",
            "source_id",
            "target",
            "snapshot_id",
            "observed_at_utc",
            "assets",
        },
    )
    if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
        raise SourceContractError("unsupported_source_version")
    if payload["kind"] != "security_report_evidence":
        raise SourceContractError("unsupported_source_kind")
    assets = payload["assets"]
    if type(assets) is not list:
        raise SourceContractError("invalid_source_assets")
    parsed = {}
    for asset in assets:
        _object(asset, {"asset_id", "state_hash"}, {"identity", "not_applicable_rules"})
        node = _text(asset["asset_id"])
        if node in parsed:
            raise SourceContractError("duplicate_source_asset")
        applicability = asset.get("not_applicable_rules", [])
        if type(applicability) is not list:
            raise SourceContractError("invalid_applicability_records")
        rules = {}
        for claim in applicability:
            _object(claim, {"baseline_id", "rule_id", "rule_fingerprint", "basis", "evidence_ref"})
            key = (_text(claim["baseline_id"]), _text(claim["rule_id"]))
            if key in rules or type(claim["basis"]) is not str or claim["basis"] not in _BASES:
                raise SourceContractError("ambiguous_or_unsupported_applicability")
            rules[key] = {
                "rule_fingerprint": _hex(claim["rule_fingerprint"]),
                "basis": claim["basis"],
                "evidence_ref": _reference(claim["evidence_ref"]),
            }
        parsed[node] = {
            "state_hash": _hex(asset["state_hash"]),
            "identity": _identity(asset.get("identity")),
            "not_applicable_rules": rules,
        }
    return {
        "source_id": _reference(payload["source_id"]),
        "target": _text(payload["target"]),
        "snapshot_id": _text(payload["snapshot_id"]),
        "observed_at": _time(payload["observed_at_utc"]),
        "assets": parsed,
        "scope": "provided_unverified_historical",
        "current_effective": "unknown",
    }


def identity_comparison(before, after):
    """Compare complete provided identities, not their authority/current validity."""
    if before is None or after is None:
        return "unknown"
    return "same_provided_identity" if before == after else "provided_identity_mismatch"


def bind_source(source, *, target, snapshot_id, snapshot, state_hashes, evaluated_at):
    """Check claims against selected stored records, without authenticating their origin."""
    if source["target"] != target or source["snapshot_id"] != snapshot_id:
        raise SourceContractError("source_target_or_snapshot_mismatch")
    if snapshot["time_basis"] != "utc_naive":
        raise SourceContractError("snapshot_time_binding_unknown")
    start, end = [_time(snapshot[k]) for k in ["started_at_utc", "finished_at_utc"]]
    if not start <= source["observed_at"] <= end or source["observed_at"] > evaluated_at:
        raise SourceContractError("source_observation_outside_snapshot_window")
    bound, gaps = {}, []
    for node, claim in source["assets"].items():
        if node not in state_hashes:
            continue
        if state_hashes[node] is None or claim["state_hash"] != state_hashes[node]:
            gaps.append({"asset_id": node, "reason_code": "source_asset_state_binding_unknown"})
            continue
        bound[node] = {
            "source_id": source["source_id"],
            "scope": source["scope"],
            "observed_at_utc": source["observed_at"].isoformat(),
            "asset": claim,
        }
    return bound, gaps
