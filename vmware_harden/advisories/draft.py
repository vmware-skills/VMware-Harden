"""Unverified draft skeletons for KEV CVEs the shipped catalog does not carry.

Drafts are output only. They are never merged into :class:`Catalog`, so a report
cannot gain a verdict from them: the CVE stays unknown until a human verifies an
official response matrix and build KB. This module reads no network source and
holds no fixed version, affected line or response matrix.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from vmware_harden.advisories.model import Catalog
from vmware_harden.advisories.refresh import _in_scope

#: Where a human must put the official source before an entry is usable.
SOURCE_PLACEHOLDER = (
    "TODO: official Broadcom advisory or build-KB URL (human verification required)"
)

_WARNING = (
    "Unverified draft: no fixed versions, affected lines or response matrix are "
    "populated. Do not publish it; verify the official advisory and build KB first."
)


@dataclass(frozen=True)
class CachedKev:
    """The KEV rows a successful ``advisories update`` left in the local cache."""

    catalog_version: str | None
    fetched_at: str | None
    rows: tuple[dict[str, str], ...]


def _catalogued_cves(catalog: Catalog) -> frozenset[str]:
    return frozenset(c.id for a in catalog.advisories for c in a.cves)


def load_cached_kev(cache_file: Path) -> CachedKev:
    """Read the cache's KEV rows, refusing anything that is not that shape.

    A missing or malformed cache is an explicit error for the caller to report;
    it is never read as "no uncatalogued CVEs".
    """
    data = json.loads(cache_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("refresh cache is not an object")
    kev = data.get("kev")
    rows = kev.get("vmware") if isinstance(kev, dict) else None
    if not isinstance(rows, list):
        raise ValueError("refresh cache has no 'kev.vmware' list; run `advisories update`")
    clean: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("cveID"), str):
            raise ValueError("refresh cache has a KEV row without a valid cveID")
        clean.append(
            {k: str(row.get(k, "")) for k in ("cveID", "vendorProject", "product", "dateAdded")}
        )
    version = kev.get("catalog_version")
    fetched = data.get("fetched_at")
    return CachedKev(
        catalog_version=version if isinstance(version, str) else None,
        fetched_at=fetched if isinstance(fetched, str) else None,
        rows=tuple(clean),
    )


def uncatalogued_kev_rows(
    catalog: Catalog, rows: tuple[dict[str, str], ...]
) -> tuple[dict[str, str], ...]:
    """KEV rows for ESXi/vCenter-scope products with no catalogued advisory."""
    known = _catalogued_cves(catalog)
    return tuple(row for row in rows if row["cveID"] not in known and _in_scope(row))


def draft_entries(catalog: Catalog, rows: tuple[dict[str, str], ...]) -> list[dict[str, object]]:
    """Draft skeletons for the uncatalogued in-scope KEV rows, in KEV order."""
    drafts: list[dict[str, object]] = []
    for row in uncatalogued_kev_rows(catalog, rows):
        drafts.append(
            {
                "status": "unverified",
                "verified": False,
                "cve": row["cveID"],
                "kev": True,
                "cvss": None,
                "cvss_reason": (
                    "Not fetched by the KEV refresh; NVD is queried only for catalogued CVEs"
                ),
                "vendor_project": row["vendorProject"],
                "product": row["product"],
                "kev_date_added": row["dateAdded"],
                "advisory_id": None,
                "title": None,
                "published": None,
                "severity": None,
                "affected": [],
                "not_affected": [],
                "uncatalogued_products": [],
                "fixed": [],
                "response_matrix": None,
                "source_url": SOURCE_PLACEHOLDER,
                "catalog_as_of": catalog.as_of.isoformat(),
                "warning": _WARNING,
            }
        )
    return drafts
