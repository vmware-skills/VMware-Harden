"""Source-bound local Tools catalog lookup; no observed platform or CVE verdict."""

import json
from importlib.resources import files


def tools_release_mapping(raw_version: str | None) -> dict:
    """Join exact raw codes only; expose catalog rows and missing instance evidence.

    Package architecture labels describe available downloads. GuestInfo guestId
    and Tools running status are not used to infer an installed package identity.
    """
    catalog = json.loads(
        files("vmware_harden").joinpath("tools_versions.json").read_text(encoding="utf-8")
    )
    release = catalog["releases"].get(raw_version) if isinstance(raw_version, str) else None
    rows = []
    if release:
        parts = release["release_version"].split(".")
        branches = {parts[0] + ".x", ".".join(parts[:2]) + ".x"}
        rows = [row for row in catalog["advisories"] if branches.intersection(row["branches"])]
    gaps = [
        "observed_platform_and_architecture_unavailable",
        "guest_package_identity_and_observation_time_unavailable",
        "advisory_catalog_is_partial",
    ]
    if not release:
        gaps.insert(0, "raw_code_not_in_reviewed_mapping")
    return {
        "status": "catalog_match" if release else "unmapped",
        "reviewed_at": catalog["reviewed_at"],
        "release": release,
        "advisory_rows": rows,
        "applicability": "unknown",
        "gaps": gaps,
    }
