"""`huntkit godmode drafts`: review the Repeater drafts agents proposed."""

from __future__ import annotations

from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..licensing.gate import require
from .model import APPROVED, REJECTED, STATUSES, DraftError
from .store import load_draft, load_drafts, set_status

ACTOR = "operator"

drafts_app = typer.Typer(
    no_args_is_help=True,
    help="Repeater drafts: review, approve for Burp, or reject. HuntKit never sends them.",
)

FEATURE = "ai_agents"
_PROGRAM_HELP = "Workspace to use (default: the only one)."


def _open(ctx: typer.Context, program: Optional[str]) -> Workspace:
    app_ctx = ctx.obj
    if not program:
        existing = list_workspaces(base=app_ctx.base, config=app_ctx.config)
        program = existing[0] if len(existing) == 1 else ""
    if not program:
        term.error("no workspace selected: pass -p <program>.")
        raise typer.Exit(2)
    return Workspace.open(program, config=app_ctx.config, base=app_ctx.base)


@drafts_app.command("list")
def list_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    status: Optional[str] = typer.Option(
        None, "--status", "-s", help=f"Only this status ({', '.join(STATUSES)})."
    ),
) -> None:
    """List drafts, oldest first."""
    require(FEATURE)
    if status is not None and status not in STATUSES:
        term.error(f"unknown status {status!r} (choose: {', '.join(STATUSES)})")
        raise typer.Exit(2)
    ws = _open(ctx, program)
    drafts = load_drafts(ws, status)
    rows = [(d.id, d.status, d.method + (" !" if d.unsafe else ""), d.url, d.title) for d in drafts]
    term.print_table(f"Drafts ({ws.program})", ["id", "status", "method", "url", "title"], rows)
    if any(d.unsafe for d in drafts):
        term.warn("! marks a method that usually changes server state.")


@drafts_app.command("show")
def show_cmd(
    ctx: typer.Context,
    draft_id: str = typer.Argument(..., help="Draft id from `drafts list`."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Show one draft and the raw request Burp will get."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        draft = load_draft(ws, draft_id)
    except DraftError as exc:
        term.error(str(exc))
        raise typer.Exit(2) from exc
    if draft is None:
        term.error(f"no draft {draft_id} in '{ws.program}'.")
        raise typer.Exit(2)
    term.print_table(
        draft.id,
        ["field", "value"],
        [
            ("status", draft.status),
            ("title", draft.title),
            ("hypothesis", draft.hypothesis),
            ("rationale", draft.rationale),
            ("expect", draft.expect),
            ("base exchange", draft.base_exchange),
            ("author", f"{draft.author} {draft.investigation}".strip()),
        ],
    )
    term.console.print(draft.raw().replace("\r\n", "\n"), markup=False, highlight=False)
    if draft.unsafe:
        term.warn(f"{draft.method} usually changes server state: check before sending.")
    if draft.redacted_headers:
        term.info("redacted at import, fill in Burp: " + ", ".join(draft.redacted_headers))


def _move(ctx: typer.Context, ids: list[str], program: Optional[str], status: str) -> None:
    require(FEATURE)
    ws = _open(ctx, program)
    gateway = ws.gateway()
    failed = False
    for draft_id in ids:
        try:
            draft = set_status(ws, gateway, ACTOR, draft_id, status)
        except DraftError as exc:
            term.error(str(exc))
            failed = True
            continue
        term.ok(f"{draft.id} {status}: {draft.method} {draft.url}")
    if failed:
        raise typer.Exit(1)


@drafts_app.command("approve")
def approve_cmd(
    ctx: typer.Context,
    ids: list[str] = typer.Argument(..., help="One or more draft ids."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Approve drafts; the Burp extension picks them up with "Fetch drafts"."""
    _move(ctx, ids, program, APPROVED)


@drafts_app.command("reject")
def reject_cmd(
    ctx: typer.Context,
    ids: list[str] = typer.Argument(..., help="One or more draft ids."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Reject drafts so they are never delivered."""
    _move(ctx, ids, program, REJECTED)
