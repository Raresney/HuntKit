"""`huntkit godmode traffic`: import proxy traffic and read what it shows."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..licensing.gate import require
from .importers import TrafficImportError, parse_export, read_export
from .intel import known_hints, param_findings
from .store import import_exchanges, load_endpoints

traffic_app = typer.Typer(
    no_args_is_help=True,
    help="HTTP intelligence over imported Burp or HAR traffic (offline).",
)

_PROGRAM_HELP = "Workspace to use (default: the only one)."
FEATURE = "http_intel"


def _open(ctx: typer.Context, program: Optional[str]) -> Workspace:
    app_ctx = ctx.obj
    if not program:
        existing = list_workspaces(base=app_ctx.base, config=app_ctx.config)
        program = existing[0] if len(existing) == 1 else ""
    if not program:
        term.error("no workspace selected: pass -p <program>.")
        raise typer.Exit(2)
    return Workspace.open(program, config=app_ctx.config, base=app_ctx.base)


@traffic_app.command("import")
def import_cmd(
    ctx: typer.Context,
    file: Path = typer.Argument(..., exists=True, dir_okay=False, help="Burp XML or HAR file."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    fmt: str = typer.Option("auto", "--format", "-f", help="auto, burp, or har."),
) -> None:
    """Import an exported Burp "Save items" XML or HAR file into the workspace.

    Values are redacted before anything is written, and requests to hosts
    outside the program scope are dropped.
    """
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        exchanges = parse_export(read_export(file), fmt.lower())
    except TrafficImportError as exc:
        term.error(str(exc))
        raise typer.Exit(2) from exc

    result = import_exchanges(ws, exchanges, actor="traffic-import")
    term.print_table(
        f"Traffic import -> {ws.program}",
        ["metric", "count"],
        [
            ("parsed", str(result.parsed)),
            ("added", str(result.added)),
            ("duplicates", str(result.duplicates)),
            ("out of scope (dropped)", str(result.out_of_scope)),
            ("values redacted", str(result.redactions)),
            ("endpoints", str(result.endpoints)),
        ],
    )
    if result.skipped_hosts:
        shown = ", ".join(result.skipped_hosts[:5])
        more = len(result.skipped_hosts) - 5
        term.warn(f"dropped out-of-scope hosts: {shown}" + (f" (+{more} more)" if more > 0 else ""))
    term.ok(f"stored under {ws.path('godmode', 'traffic')}")


@traffic_app.command("endpoints")
def endpoints_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    host: Optional[str] = typer.Option(None, "--host", help="Only endpoints on this host."),
    limit: int = typer.Option(50, "--limit", "-n", min=1, help="Rows to show."),
) -> None:
    """List the templated endpoints seen in imported traffic."""
    require(FEATURE)
    ws = _open(ctx, program)
    endpoints = load_endpoints(ws)
    if host:
        endpoints = [e for e in endpoints if f"//{host.lower()}" in e.origin]
    if not endpoints:
        term.info("no imported traffic yet: run `huntkit godmode traffic import <file>`.")
        return
    rows = [
        (
            e.method,
            e.origin,
            e.template,
            str(e.hits),
            ",".join(str(s) for s in sorted(e.statuses)) or "-",
            ", ".join(sorted(e.params)) or "-",
        )
        for e in endpoints[:limit]
    ]
    term.print_table(
        f"Endpoints ({len(endpoints)})",
        ["method", "origin", "template", "hits", "status", "params"],
        rows,
    )
    if len(endpoints) > limit:
        term.info(f"showing {limit} of {len(endpoints)}; raise --limit to see more.")


@traffic_app.command("params")
def params_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    hint: Optional[str] = typer.Option(None, "--hint", help="Only this bug class."),
    limit: int = typer.Option(100, "--limit", "-n", min=1, help="Rows to show."),
) -> None:
    """Show parameters worth testing, with the bug class each one suggests."""
    require(FEATURE)
    if hint and hint.lower() not in known_hints():
        term.error(f"unknown hint {hint!r}; use one of: {', '.join(known_hints())}")
        raise typer.Exit(2)
    ws = _open(ctx, program)
    findings = param_findings(load_endpoints(ws), hint.lower() if hint else None)
    if not findings:
        term.info("no parameter hints yet.")
        return
    rows = [
        (f.hint, f.param, ",".join(f.locations), f.endpoint, f.reason, f.sample or "-")
        for f in findings[:limit]
    ]
    term.print_table(
        f"Parameter hints ({len(findings)})",
        ["hint", "param", "where", "endpoint", "why", "sample"],
        rows,
    )
    if len(findings) > limit:
        term.info(f"showing {limit} of {len(findings)}; raise --limit to see more.")
