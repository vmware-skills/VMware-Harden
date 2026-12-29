"""`vmware-harden report` — show last scan's violations.

Stub for Task 9; full implementation lands in Task 10 via cli.runner.
"""
import typer
from vmware_policy import cli_local

app = typer.Typer()


@app.callback(invoke_without_command=True)
@cli_local("reads violations from the local compliance database")
def show(
    ctx: typer.Context,
    db: str = typer.Option(
        "~/.vmware-harden/twin.duckdb", envvar="VMWARE_HARDEN_DB",
        help="Path to Twin database file.",
    ),
    format: str = typer.Option("text", help="Report format: text, json or csv."),
    limit: int = typer.Option(
        500, help="Max violations to print; a note reports the true total."
    ),
) -> None:
    """Show the last scan's violations."""
    if ctx.invoked_subcommand is not None:
        return
    from vmware_harden.cli.runner import run_report

    if format not in ("text", "json", "csv"):
        # An unknown value used to fall through to text: a script asking for a
        # format it then parsed got prose instead of an error.
        typer.echo(f"--format must be text, json or csv (got {format!r}).", err=True)
        raise typer.Exit(code=2)
    if limit < 1:
        typer.echo("--limit must be >= 1.", err=True)
        raise typer.Exit(code=2)
    run_report(db=db, format=format, limit=limit)


@app.command("hyperarmor-context")
@cli_local("reads a local HyperArmor summary file without network access")
def hyperarmor_context(path: str = typer.Argument(..., help="Local Monitor summary JSON.")) -> None:
    """Show fleet context alongside unknown asset posture; it proves no mitigation."""
    import json
    from pathlib import Path

    from vmware_harden.hyperarmor_context import posture_with_context

    try:
        with Path(path).open(mode="rb") as handle:
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("invalid input")
        result = posture_with_context(json.loads(raw))
    except (OSError, ValueError, UnicodeError):
        typer.echo("Invalid HyperArmor context.", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps(result, default=str, ensure_ascii=True))


@app.command("care")
@cli_local("compares two explicit snapshots in the local compliance database")
def care(
    before: str = typer.Option(..., help="Earlier snapshot ID."),
    after: str = typer.Option(..., help="Later snapshot ID."),
    target: str = typer.Option(..., help="Exact target shared by both snapshots."),
    asset_id: list[str] = typer.Option(
        ..., help="Stable asset ID; repeat for the shared inventory."
    ),
    db: str = typer.Option("~/.vmware-harden/twin.duckdb", envvar="VMWARE_HARDEN_DB"),
    max_age_hours: int = typer.Option(168, min=1, help="Evidence freshness threshold."),
    evaluated_at: str | None = typer.Option(
        None, help="UTC report evaluation time; defaults to now."
    ),
) -> None:
    """Return JSON coverage and risk changes for one explicit asset inventory."""
    import json
    from datetime import datetime, timezone
    from pathlib import Path

    import duckdb

    from vmware_harden.care_report import care_report
    from vmware_harden.store.twin import Twin

    twin = None
    try:
        path = Path(db).expanduser()
        if not path.is_file():
            raise ValueError("Database missing")
        twin = Twin.open_readonly(path)
        result = care_report(
            twin,
            before,
            after,
            target=target,
            asset_ids=asset_id,
            max_age_hours=max_age_hours,
            evaluated_at=evaluated_at or datetime.now(timezone.utc),
        )
    except (OSError, ValueError, duckdb.Error):
        typer.echo(
            "Cannot compare snapshots: check target, IDs, inventory, schema and UTC time order.",
            err=True,
        )
        raise typer.Exit(2) from None
    finally:
        if twin is not None:
            twin.close()
    typer.echo(json.dumps(result, ensure_ascii=True))


@app.command("security-events")
@cli_local("reads local Monitor or Log Insight event JSON and produces typed observations")
def security_events(
    path: str = typer.Argument(..., help="Returned source event JSON file."),
    source: str = typer.Option(..., help="monitor or log-insight."),
    target: str = typer.Option(..., help="Reported query target."),
    start: str = typer.Option(..., help="Inclusive UTC-aware window start."),
    end: str = typer.Option(..., help="Inclusive UTC-aware window end."),
    administrator_role_id: list[int] = typer.Option(
        [], help="Caller-reported administrator role ID; repeat as needed."
    ),
    field_map: str | None = typer.Option(
        None, help="Explicit Log Insight parser field mapping JSON."
    ),
) -> None:
    """Observe SSH, lockdown, administrator permission and failed-login records."""
    import json
    from pathlib import Path

    from vmware_harden.event_observations import observe_security_events

    try:
        payload = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        mapping = (
            json.loads(Path(field_map).expanduser().read_text(encoding="utf-8"))
            if field_map
            else None
        )
        result = observe_security_events(
            payload,
            source=source,
            target=target,
            start=start,
            end=end,
            administrator_role_ids=administrator_role_id,
            field_map=mapping,
        )
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        typer.echo("Invalid event JSON, source fields, target or UTC-aware window.", err=True)
        raise typer.Exit(2) from None
    typer.echo(json.dumps(result, ensure_ascii=True))


@app.command("security")
@cli_local("reads an explicit local snapshot and projects recorded security evidence")
def security(
    snapshot: str = typer.Option(
        ..., help="Exact historical snapshot ID; never defaults to latest."
    ),
    target: str = typer.Option(..., help="Exact target recorded by that snapshot."),
    asset_id: list[str] = typer.Option(
        ..., help="Exact stored asset ID; repeat for the inventory."
    ),
    db: str = typer.Option("~/.vmware-harden/twin.duckdb", envvar="VMWARE_HARDEN_DB"),
    format: str = typer.Option("json", help="json or text; both retain the same evidence fields."),
    before: str | None = typer.Option(
        None, help="Explicit earlier snapshot for historical comparison."
    ),
    max_age_hours: int = typer.Option(168, min=1, help="Freshness interval in hours."),
    evaluated_at: str | None = typer.Option(
        None, help="Timezone-aware evaluation time; defaults to now."
    ),
    sources: str | None = typer.Option(
        None, help="Optional local JSON list of historical source claims."
    ),
    context: str | None = typer.Option(
        None, help="Optional local JSON list of MVP1/2 exported reports."
    ),
) -> None:
    """Read recorded coverage, findings and four separate security facts without rescanning."""
    import json
    import os
    import stat
    from pathlib import Path

    from vmware_harden.security_report import SecurityReportError, report_from_file

    def read_list(path):
        if path is None:
            return None

        def distinct(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError
                result[key] = value
            return result

        selected = Path(path).expanduser()
        expected = selected.stat()
        if not stat.S_ISREG(expected.st_mode):
            raise ValueError
        # A replacement FIFO must not block at open before descriptor validation.
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(selected, flags), "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or (
                opened.st_dev, opened.st_ino
            ) != (expected.st_dev, expected.st_ino):
                raise ValueError
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
        if type(value) is not list:
            raise ValueError
        return value

    try:
        if format not in {"json", "text"}:
            raise ValueError
        result = report_from_file(
            db,
            snapshot,
            target=target,
            asset_ids=asset_id,
            evaluated_at=evaluated_at,
            max_age_hours=max_age_hours,
            before_snapshot_id=before,
            source_reports=read_list(sources),
            context_evidence=read_list(context),
        )
    except (OSError, ValueError, UnicodeError, RecursionError, SecurityReportError):
        typer.echo(
            "Cannot report security: check existing DB, exact snapshot/target/assets, "
            "timezone-aware time and JSON-list evidence files.",
            err=True,
        )
        raise typer.Exit(2) from None
    if format == "text":
        typer.echo("Historical security evidence — current state unknown")
    typer.echo(json.dumps(result, ensure_ascii=True, indent=2 if format == "text" else None))
