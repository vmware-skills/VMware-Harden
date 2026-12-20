"""Selected vendor Product/Component rows; local assessment of explicit inventory."""

import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field
from vmware_policy import sanitize

from vmware_harden.advisories.model import Product
from vmware_harden.posture import four_facts


class ResponseRow(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    product: Product
    component: str
    official_product: str
    official_component: str | None = None
    advisory: str
    revision: str | None
    published: date | None
    updated: date | None
    source_document_date: date | None = None
    checked_on: date
    portal_updated: date | None = None
    source: str
    cves: list[str] = Field(min_length=1)
    branches: list[str] = Field(min_length=1)
    os: list[str] = Field(default_factory=lambda: ["any"])
    architectures: list[str] = Field(default_factory=lambda: ["any"])
    mode: Literal["numeric_floor", "exact_fix", "not_affected", "vendor_package", "patch_pending"]
    version_scope: Literal["component", "deployment_product"] = "component"
    deployment_products: list[str] = Field(default_factory=list)
    fixed: str | None = None
    note: str | None = None


class ComponentEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1)
    target: str = Field(min_length=1)
    product: Product
    component: str | None = None
    version: str | None = None
    build: int | str | None = None
    os: str | None = None
    architecture: str | None = None
    deployment_product: str | None = None
    deployment_version: str | None = None
    distribution: str | None = None
    package_version: str | None = None
    source: str | None = None
    observed_at: str | None = None


class _Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    components: list[ComponentEvidence]


def load_matrix() -> list[ResponseRow]:
    path = Path(__file__).with_name("response-matrix.yaml")
    with path.open(encoding="utf-8") as stream:
        rows = yaml.safe_load(stream)
    return [ResponseRow.model_validate(row) for row in rows]


def _numeric(value: str | None) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
        return None
    return tuple(int(part) for part in value.split("."))


def _branch(version: str | None, pattern: str) -> int:
    # A nonnumeric vendor patch suffix is handled only by exact-fix rows.
    base = version.split("-", 1)[0] if isinstance(version, str) else None
    parts = _numeric(base)
    expected = pattern.split(".")
    if parts is None:
        return -1
    for index, segment in enumerate(expected):
        if segment == "x":
            return index if len(parts) > index else -1
        if index >= len(parts) or not segment.isascii() or not segment.isdecimal():
            return -1
        if int(segment) != parts[index]:
            return -1
    return len(expected) if len(parts) == len(expected) else -1


def _known_time(value: str | None) -> bool:
    if not value:
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() is not None
    except (ValueError, OverflowError):
        return False


def _judge(
    record: ComponentEvidence, rows: list[ResponseRow]
) -> tuple[str, str, list[ResponseRow]]:
    if not record.source or not record.source.strip() or not _known_time(record.observed_at):
        return "unknown", "Component source or UTC observation time missing", []
    candidates = []
    for row in rows:
        if record.component != row.component:
            continue
        if row.mode != "exact_fix" and _numeric(record.version) is None:
            continue
        scope_version = record.version
        if row.version_scope == "deployment_product":
            if record.deployment_product not in row.deployment_products:
                continue
            scope_version = record.deployment_version
        specificity = max(_branch(scope_version, branch) for branch in row.branches)
        if specificity < 0:
            continue
        if "any" not in row.os and record.os not in row.os:
            continue
        if "any" not in row.architectures and record.architecture not in row.architectures:
            continue
        candidates.append((specificity, row))
    if not candidates:
        return "unknown", "Component, branch, OS or architecture has no verified row", []
    specificity = max(score for score, _ in candidates)
    chosen = [row for score, row in candidates if score == specificity]
    results = set()
    for row in chosen:
        if row.mode == "not_affected":
            status = "not_affected"
        elif row.mode == "vendor_package":
            status = "unknown"
        elif row.mode == "patch_pending":
            status = "affected" if _numeric(record.version) is not None else "unknown"
        elif row.mode == "exact_fix":
            status = (
                "fixed"
                if record.version == row.fixed
                else ("affected" if _numeric(record.version) is not None else "unknown")
            )
        else:
            version, fixed = _numeric(record.version), _numeric(row.fixed)
            if (
                version is None
                or fixed is None
                or (row.version_scope == "deployment_product" and version[0] != fixed[0])
            ):
                status = "unknown"
            else:
                width = max(len(version), len(fixed))
                status = (
                    "fixed"
                    if version + (0,) * (width - len(version))
                    >= fixed + (0,) * (width - len(fixed))
                    else "affected"
                )
        results.add(status)
    if len(results) != 1:
        return "unknown", "Equally specific response rows disagree", chosen
    status = results.pop()
    reason = (
        "Linux vendor package/backport mapping is not catalogued"
        if any(row.mode == "vendor_package" for row in chosen)
        else "Exact vendor patch label required; unlisted suffix remains unknown"
        if status == "unknown"
        else "Reported component version matched selected official response row"
    )
    return status, reason, chosen


def _public(value):
    if isinstance(value, str):
        return sanitize(value)
    if isinstance(value, dict):
        return {key: _public(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_public(item) for item in value]
    return value


def assess_components(payload: dict) -> dict:
    """No discovery, raw-Tools conversion or detection-signature inference."""
    inventory = _Inventory.model_validate(payload)
    rows = load_matrix()
    output = []
    for record in inventory.components:
        relevant = [row for row in rows if row.product == record.product]
        cves = sorted({cve for row in relevant for cve in row.cves})
        verdicts = []
        for cve in cves:
            selected = [row for row in relevant if cve in row.cves]
            status, reason, matched = _judge(record, selected)
            # Unknown results still retain the available source/coverage rows.
            sources = matched or selected
            verdicts.append(
                {
                    "cve": cve,
                    "status": status,
                    "reason": reason,
                    "response_rows": [row.model_dump(mode="json") for row in sources],
                    "facts": four_facts(
                        status,
                        {
                            "source_health": "unknown",
                            "uncovered": [
                                {"scope": "estate_and_unlisted_advisories", "count": None}
                            ],
                        },
                        source=record.source,
                        observed_at=record.observed_at,
                        exposure_source_health="unknown",
                    )["facts"],
                }
            )
        if not cves:
            verdicts.append(
                {
                    "cve": None,
                    "status": "unknown",
                    "reason": (
                        "Use the existing build-based ESXi/vCenter catalog; "
                        "no selected component row"
                    ),
                }
            )
        output.append(
            {"evidence": record.model_dump(), "basis": "caller_reported", "verdicts": verdicts}
        )
    return _public(
        {
            "input_sha256": hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode("utf-8")
            ).hexdigest(),
            "coverage_kind": "selected_official_product_component_rows",
            "covered_products": sorted({row.product for row in rows}),
            "estate_coverage": "unknown",
            "all_advisories_coverage": "unknown",
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "components": output,
        }
    )
