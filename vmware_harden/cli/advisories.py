"""`vmware-harden advisories` — inspect and (optionally) refresh the VMSA catalog."""

import http.client
import json
import time
import urllib.error
import urllib.request

import typer
from vmware_policy import audited, cli_local

from vmware_harden.advisories import catalog as catalog_mod
from vmware_harden.advisories.draft import draft_entries, load_cached_kev
from vmware_harden.advisories.refresh import MAX_BODY_BYTES, RefreshError, refresh

app = typer.Typer(no_args_is_help=True)

_TIMEOUT_SECONDS = 30
_sleep = time.sleep


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https: never downgrade the two fixed URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(
                newurl, code, f"refused redirect to non-https URL {newurl}", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# A URL opener, not text file I/O — bound under its own name so the package's
# "every open() declares utf-8" gate keeps meaning what it says.
_open_url = urllib.request.build_opener(_HttpsOnlyRedirect()).open


def _open(req: urllib.request.Request, timeout: float):
    return _open_url(req, timeout=timeout)  # nosec B310 - fixed https URLs only


def _http_get(url: str) -> bytes:
    """GET ``url`` (one of the two fixed refresh URLs), reading at most one byte
    past the size cap so an oversized body is detected, not held in memory."""
    req = urllib.request.Request(url, headers={"User-Agent": "vmware-harden advisories update"})
    try:
        with _open(req, timeout=_TIMEOUT_SECONDS) as resp:
            return resp.read(MAX_BODY_BYTES + 1)
    except (OSError, http.client.HTTPException) as e:
        # URLError, HTTPError and timeouts are OSError; IncompleteRead and
        # BadStatusLine are HTTPException.
        raise RefreshError(f"{url.split('?')[0]}: {type(e).__name__}: {e}") from e


@app.command("update")
@audited("update_advisory_catalog")
def update_cmd(
    nvd: bool = typer.Option(
        False,
        "--nvd/--no-nvd",
        help="Also read CVSS scores from NVD (one request per CVE, rate-limited). Off by default.",
    ),
) -> None:
    """Refresh KEV flags (CISA) and missing CVSS (NVD) into a local cache.

    Outbound HTTPS to cisa.gov and nvd.nist.gov only. The shipped catalog is
    not changed; which advisories exist and which builds fix them still come
    from it.
    """
    path = catalog_mod.cache_path()
    try:
        result = refresh(
            catalog_mod.load_shipped_catalog(),
            path,
            http_get=_http_get,
            include_nvd=nvd,
            sleep=_sleep,
        )
    except (RefreshError, OSError) as e:
        # OSError here is the cache write (disk full, permissions): the temp
        # file is removed and the previous cache stands.
        # A separate non-secret status never overwrites the previous enrichment data.
        from datetime import datetime, timezone

        from vmware_harden.advisories.refresh import _write_atomic

        try:
            _write_atomic(
                path.with_name("advisories-refresh-status.json"),
                {"status": "failed", "observed_at": datetime.now(timezone.utc).isoformat()},
            )
        except OSError:
            typer.echo("Could not retain refresh-failure status.", err=True)
        typer.echo(
            f"Catalog not refreshed: {e}. The previous cache, if any, is unchanged.", err=True
        )
        raise typer.Exit(code=1) from e
    try:
        path.with_name("advisories-refresh-status.json").unlink(missing_ok=True)
    except OSError:
        typer.echo("Refresh succeeded but previous failure status could not be cleared.", err=True)
    catalog_mod.reset_cache()

    typer.echo(f"Refreshed: CISA KEV {result.kev_catalog_version} → {result.cache_path}")
    if result.kev_newly_flagged:
        typer.echo(f"  Now flagged as exploited in the wild: {', '.join(result.kev_newly_flagged)}")
    for cve, reason in result.nvd_failures:
        typer.echo(f"  NVD record for {cve} not read ({reason}); its CVSS was not refreshed")
    for cve, ours, theirs in result.cvss_disagreements:
        typer.echo(f"  CVSS differs for {cve}: catalog {ours}, NVD {theirs} (catalog value kept)")
    if result.kev_not_catalogued:
        typer.echo(
            f"  {len(result.kev_not_catalogued)} VMware/Broadcom CVE(s) in KEV are in no "
            "catalogued advisory — this catalog cannot judge them:"
        )
        for row in result.kev_not_catalogued:
            typer.echo(f"    {row['cveID']}  {row['product']}  (added {row['dateAdded']})")
    if result.kev_other_vmware:
        typer.echo(
            f"  ({result.kev_other_vmware} other VMware/Broadcom KEV entries are for products "
            "this catalog does not judge, e.g. Spring or Aria.)"
        )


@app.command("drafts")
@cli_local("reads the local advisory refresh cache; no network or remote access")
def drafts_cmd() -> None:
    """List KEV CVEs with no catalogued advisory and emit unverified draft skeletons.

    Reads only the cache written by ``advisories update``. Drafts carry no
    fixed version, affected line or response matrix, and are never added to the
    catalog, so an existing report verdict for them stays unknown.
    """
    cat = catalog_mod.load_catalog()
    try:
        cached = load_cached_kev(catalog_mod.cache_path())
    except (OSError, ValueError, TypeError) as e:
        typer.echo(
            f"No usable refresh cache ({type(e).__name__}): {e}. "
            "Run `vmware-harden advisories update` first; no drafts were created.",
            err=True,
        )
        raise typer.Exit(code=1) from e
    drafts = draft_entries(cat, cached.rows)
    typer.echo(
        json.dumps(
            {
                "status": "unverified",
                "catalog_as_of": cat.as_of.isoformat(),
                "kev_catalog_version": cached.catalog_version,
                "kev_fetched_at": cached.fetched_at,
                "catalog_cache_health": cat.cache_health,
                "count": len(drafts),
                "cves": [d["cve"] for d in drafts],
                "drafts": drafts,
            },
            indent=2,
            ensure_ascii=False,
        )
    )


@app.command("show")
@cli_local("reads the shipped advisory catalog and the local refresh cache")
def show_cmd() -> None:
    """Show the catalog date, its advisories, and the refresh state."""
    cat = catalog_mod.load_catalog()
    typer.echo(f"Catalog as of {cat.as_of.isoformat()} — {len(cat.advisories)} advisories")
    for a in cat.advisories:
        kev = " KEV" if a.kev else ""
        typer.echo(f"  {a.id}  {a.severity}{kev}  {', '.join(c.id for c in a.cves)}")
    if cat.shipped_kev_catalog_version:
        checked = (
            cat.shipped_kev_checked_at.isoformat() if cat.shipped_kev_checked_at else "unknown"
        )
        typer.echo(
            f"Shipped KEV snapshot: CISA KEV {cat.shipped_kev_catalog_version} (checked {checked})"
        )
    if cat.kev_refreshed_at is None:
        typer.echo(
            "KEV flags: never refreshed (shipped values). Run `vmware-harden advisories update`."
        )
    else:
        typer.echo(
            f"KEV flags: refreshed {cat.kev_refreshed_at.isoformat()} "
            f"(CISA KEV {cat.kev_catalog_version})"
        )


@app.command("assess")
@cli_local("reads local component inventory and selected official response-matrix rows")
def assess_cmd(
    path: str = typer.Argument(..., help="Explicit component inventory JSON file.")
) -> None:
    """Assess selected NSX/Avi/Tools/Operations/Horizon/VKS component versions."""
    from pathlib import Path

    from vmware_harden.advisories.response_matrix import assess_components

    try:
        payload = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        result = assess_components(payload)
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        typer.echo("Invalid component inventory or local response matrix.", err=True)
        raise typer.Exit(2) from None
    typer.echo(json.dumps(result, ensure_ascii=True))
