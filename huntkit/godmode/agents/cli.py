"""`huntkit godmode agents`: run and read agent investigations."""

from __future__ import annotations

from typing import Optional

import typer

from ...ai.providers import get_provider, provider_names
from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..licensing.gate import require
from .budget import Budget
from .llm import AgentLLM
from .orchestrator import NoTraffic, list_investigations, load_investigation, run_investigation

agents_app = typer.Typer(
    no_args_is_help=True,
    help="AI agents over captured traffic (read-only, every step through the policy gateway).",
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


def _confirm_cloud(provider: str, host: str, max_calls: int, assume_yes: bool) -> bool:
    term.warn(
        f"'{provider}' is a CLOUD model. This investigation sends redacted workspace "
        f"data (endpoint inventory, request samples, recon signals) to {host}, in up "
        f"to {max_calls} calls. Each call is checked and logged in audit.jsonl."
    )
    if assume_yes:
        term.info("--yes supplied: sending without a prompt.")
        return True
    return typer.confirm("Send it?", default=False)


@agents_app.command("run")
def run_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    provider: Optional[str] = typer.Option(
        None, "--provider", help="ollama, anthropic, or openai."
    ),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Override the model."),
    goal: str = typer.Option("", "--goal", "-g", help="What to focus on, in a few words."),
    max_calls: int = typer.Option(24, "--max-calls", min=1, help="Model call budget."),
    max_tokens: int = typer.Option(
        200_000, "--max-tokens", min=1000, help="Estimated token budget."
    ),
    drafts: bool = typer.Option(
        False, "--drafts", help="Also propose Repeater drafts for the hypotheses."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the cloud-send confirmation."),
) -> None:
    """Run the HTTP analyst and the hypothesis agent over the imported traffic."""
    require(FEATURE)
    app_ctx = ctx.obj
    ws = _open(ctx, program)
    config = app_ctx.config

    name = (provider or config.ai.provider or "ollama").strip().lower()
    prov = get_provider(name)
    if prov is None:
        term.error(f"unknown AI provider: {name} (choose: {', '.join(provider_names())})")
        raise typer.Exit(2)
    if not prov.available(config):
        term.error(f"provider '{name}' is not usable right now.")
        raise typer.Exit(1)
    model_id = model or (
        config.ai.model if name == config.ai.provider and config.ai.model else prov.default_model
    )

    consent = False
    if not prov.is_local:
        consent = _confirm_cloud(name, prov.endpoint_host(config), max_calls, yes)
        if not consent:
            term.warn("aborted: nothing was sent off your machine.")
            raise typer.Exit(0)

    llm = AgentLLM(
        prov,
        config,
        ws.gateway(),
        Budget(max_calls=max_calls, max_tokens=max_tokens),
        model=model_id,
        cloud_consent=consent,
    )
    term.banner(f"agents -> {ws.program}  ({name} / {model_id})")

    def show(event: dict) -> None:
        kind = event.get("event")
        if kind == "tool":
            term.bullet(f"{event['agent']}: {event['tool']}", "muted")
        elif kind in ("tool_error", "protocol_error"):
            term.bullet(f"{event['agent']}: {event['error']}", "warn")

    try:
        inv = run_investigation(ws, llm, goal=goal, drafts=drafts, on_event=show)
    except NoTraffic as exc:
        term.error(str(exc))
        term.info(f"import some first:  huntkit godmode traffic import <file> -p {ws.program}")
        raise typer.Exit(2) from exc

    _render(inv.to_dict())
    if inv.drafts:
        term.info(
            f"{len(inv.drafts)} Repeater draft(s) proposed. Review them: "
            f"huntkit godmode drafts list -p {ws.program}"
        )
    if inv.status != "done":
        term.warn(f"stopped early: {inv.error}")
        raise typer.Exit(1)


def _render(inv: dict) -> None:
    rows = [
        (h["confidence"], h["bug_class"], h["title"], h["endpoint"], h["next_check"])
        for h in inv["hypotheses"]
    ]
    term.print_table(
        f"{inv['id']}  hypotheses",
        ["confidence", "class", "title", "endpoint", "next check"],
        rows,
    )
    usage = inv.get("usage", {})
    term.info(
        f"{len(inv['observations'])} observation(s), {len(inv['hypotheses'])} hypothesis(es), "
        f"{len(inv['dropped'])} dropped; {usage.get('calls', 0)} model call(s), "
        f"~{usage.get('tokens_estimated', 0)} tokens"
    )


@agents_app.command("list")
def list_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """List past investigations."""
    require(FEATURE)
    ws = _open(ctx, program)
    rows = [
        (i["id"], i["status"], f"{i['provider']}/{i['model']}", str(len(i["hypotheses"])))
        for i in list_investigations(ws)
    ]
    term.print_table(
        f"Investigations ({ws.program})", ["id", "status", "model", "hypotheses"], rows
    )


@agents_app.command("show")
def show_cmd(
    ctx: typer.Context,
    inv_id: str = typer.Argument(..., help="Investigation id from `agents list`."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Show one investigation's hypotheses."""
    require(FEATURE)
    ws = _open(ctx, program)
    inv = load_investigation(ws, inv_id)
    if inv is None:
        term.error(f"no investigation {inv_id} in '{ws.program}'.")
        raise typer.Exit(2)
    _render(inv)
