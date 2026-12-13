"""`huntkit godmode bridge`: run the local bridge for the Burp extension."""

from __future__ import annotations

import os
from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..evidence.cli import FEATURE as EVIDENCE_FEATURE
from ..licensing.gate import require
from .server import DEFAULT_PORT, BridgeError, BridgeServer, new_token
from .session import Session, read_session, remove_session, session_path, write_session

FEATURE = "burp_bridge"

bridge_app = typer.Typer(
    no_args_is_help=True,
    help="Local bridge that receives traffic from the HuntKit Burp extension.",
)


def _open(ctx: typer.Context, program: Optional[str]) -> Workspace:
    app_ctx = ctx.obj
    if not program:
        existing = list_workspaces(base=app_ctx.base, config=app_ctx.config)
        program = existing[0] if len(existing) == 1 else ""
    if not program:
        term.error("no workspace selected: pass -p <program>.")
        raise typer.Exit(2)
    return Workspace.open(program, config=app_ctx.config, base=app_ctx.base)


@bridge_app.command("serve")
def serve(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(
        None, "--program", "-p", help="Workspace that receives the traffic."
    ),
    port: int = typer.Option(DEFAULT_PORT, "--port", min=0, max=65535, help="0 picks a free port."),
    host: str = typer.Option("127.0.0.1", "--host", help="Loopback address to bind."),
) -> None:
    """Receive Burp traffic into a workspace until Ctrl+C.

    The workspace must have a scope: the bridge sees everything Burp proxies,
    and the scope is what keeps unrelated browsing out of the engagement.
    """
    license_state = require(FEATURE)
    ws = _open(ctx, program)
    if not ws.scope_in:
        term.error(f"workspace {ws.program!r} has no in-scope entries.")
        term.info(f"set one first: huntkit init {ws.program} -s '*.example.com'")
        raise typer.Exit(2)
    try:
        server = BridgeServer(
            ws,
            token=new_token(),
            host=host,
            port=port,
            evidence=license_state.grants(EVIDENCE_FEATURE),
        )
    except (BridgeError, OSError) as exc:
        term.error(f"bridge did not start: {exc}")
        raise typer.Exit(1) from exc

    path = write_session(Session(server.url, server.token, ws.program, os.getpid()))
    term.banner(f"bridge  ->  {ws.program}")
    term.ok(f"listening on {server.url} (loopback only)")
    term.info(f"session file for the extension: {path}")
    term.info("in Burp: HuntKit tab -> Load session. Ctrl+C stops the bridge.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        remove_session(path)
    st = server.stats
    term.ok(
        f"bridge stopped: {st.received} received, {st.added} added, "
        f"{st.duplicates} duplicate(s), {st.out_of_scope} out of scope, {st.rejected} rejected."
    )


@bridge_app.command("info")
def info(
    show_token: bool = typer.Option(False, "--show-token", help="Print the full token."),
) -> None:
    """Show the running bridge session, if any."""
    session = read_session()
    if session is None:
        term.info(f"no bridge running (no session at {session_path()}).")
        raise typer.Exit(1)
    token = session.token if show_token else session.token[:4] + "…"
    term.print_table(
        "Bridge session",
        ["field", "value"],
        [
            ("url", session.url),
            ("program", session.program),
            ("pid", str(session.pid)),
            ("token", token),
        ],
    )
