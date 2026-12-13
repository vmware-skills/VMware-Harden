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
