"""`huntkit godmode`: edition status and readiness checks."""

from __future__ import annotations

import typer

from ..core.workspace import default_base
from ..utils import terminal as term
from .agents.cli import agents_app
from .bridge.cli import bridge_app
from .dashboard.cli import dashboard_cmd
from .doctor import CheckState, has_failures, run_checks
from .drafts.cli import drafts_app
from .edition import edition_info
from .evidence.cli import evidence_app
from .features import FEATURES, available_features
from .graph.cli import graph_app
from .licensing.cli import license_app
from .traffic.cli import traffic_app

godmode_app = typer.Typer(
    no_args_is_help=True,
    help="God Mode edition: status, feature catalog, and readiness checks.",
)
godmode_app.add_typer(license_app, name="license")
godmode_app.add_typer(bridge_app, name="bridge")
godmode_app.add_typer(traffic_app, name="traffic")
godmode_app.add_typer(agents_app, name="agents")
godmode_app.add_typer(drafts_app, name="drafts")
godmode_app.add_typer(evidence_app, name="evidence")
godmode_app.add_typer(graph_app, name="graph")
godmode_app.command("dashboard")(dashboard_cmd)

_STATE_STYLE = {
    CheckState.OK: "[ok]ok[/ok]",
    CheckState.INFO: "[muted]info[/muted]",
    CheckState.WARN: "[warn]warn[/warn]",
    CheckState.FAIL: "[error]fail[/error]",
}


def _feature_status(available: bool) -> str:
    return "[ok]available[/ok]" if available else "[muted]planned[/muted]"


@godmode_app.command("status")
def status() -> None:
    """Show the edition, versions, license state, and the feature catalog."""
    info = edition_info()
    term.banner(f"HuntKit {info.title}")
    term.print_table(
        "Edition",
        ["field", "value"],
        [
            ("edition", info.title),
            ("core version", info.core_version),
            ("god mode version", info.godmode_version),
            ("core compatible", "yes" if info.core_ok else "no"),
            ("license", info.license),
        ],
    )

    table = term.make_table("Features", ["id", "feature", "milestone", "status", "tier"])
    for f in FEATURES:
        tier = "paid" if f.paid else "free"
        table.add_row(f.id, f.title, f.milestone, _feature_status(f.available), tier)
    term.console.print(table)
    term.info(f"{len(available_features())}/{len(FEATURES)} God Mode features available.")
    if not info.core_ok:
        term.warn("core is older than this edition supports; run `huntkit godmode doctor`.")


@godmode_app.command("doctor")
def doctor(ctx: typer.Context) -> None:
    """Check what God Mode needs: core version, workspace, AI gate, prerequisites."""
    app_ctx = ctx.obj
    base = app_ctx.base or default_base(app_ctx.config)
    checks = run_checks(app_ctx.config, base=base)

    term.banner("HuntKit God Mode doctor")
    table = term.make_table("", ["check", "state", "detail"])
    for c in checks:
        table.add_row(c.name, _STATE_STYLE[c.state], c.detail)
    term.console.print(table)

    if has_failures(checks):
        term.error("God Mode is not ready: fix the failed checks above.")
        raise typer.Exit(1)
    term.ok("God Mode ready for the features built so far.")
