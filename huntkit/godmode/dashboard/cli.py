"""`huntkit godmode dashboard`: serve the read-only web view of a workspace."""

from __future__ import annotations

import webbrowser
from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..licensing.gate import require
from .server import DEFAULT_PORT, DashboardError, DashboardServer, new_token

FEATURE = "web_dashboard"


def _open(ctx: typer.Context, program: Optional[str]) -> Workspace:
    app_ctx = ctx.obj
    if not program:
        existing = list_workspaces(base=app_ctx.base, config=app_ctx.config)
        program = existing[0] if len(existing) == 1 else ""
    if not program:
        term.error("no workspace selected: pass -p <program>.")
        raise typer.Exit(2)
    return Workspace.open(program, config=app_ctx.config, base=app_ctx.base)


def dashboard_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(
        None, "--program", "-p", help="Workspace to show (default: the only one)."
    ),
    port: int = typer.Option(DEFAULT_PORT, "--port", min=0, max=65535, help="0 picks a free port."),
    host: str = typer.Option("127.0.0.1", "--host", help="Loopback address to bind."),
    browser: bool = typer.Option(
        True, "--open/--no-open", help="Open the dashboard in your default browser."
    ),
) -> None:
    """Serve a read-only web dashboard for a workspace until Ctrl+C."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        server = DashboardServer(ws, token=new_token(), host=host, port=port)
    except (DashboardError, OSError) as exc:
        term.error(f"dashboard did not start: {exc}")
        raise typer.Exit(1) from exc

    term.banner(f"dashboard  ->  {ws.program}")
    term.ok(f"listening on {server.origin} (loopback only, read-only)")
    term.info(f"open: {server.login_url}")
    term.info("the link signs this browser in; keep it to yourself. Ctrl+C stops the dashboard.")
    if browser:
        webbrowser.open(server.login_url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    term.ok("dashboard stopped.")
