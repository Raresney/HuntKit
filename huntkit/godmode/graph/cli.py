"""`huntkit godmode graph`: the attack graph over everything in the workspace."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import filesystem as fs
from ...utils import terminal as term
from ..licensing.gate import require
from .build import build_graph
from .export import FORMATS, render
from .model import KINDS, Graph
from .paths import attack_paths

graph_app = typer.Typer(
    no_args_is_help=True,
    help="Attack graph: hosts, endpoints, params, signals, leads, findings and evidence.",
)

FEATURE = "attack_graph"
_PROGRAM_HELP = "Workspace to use (default: the only one)."
_HOST_HELP = "Only this host and the playbooks it points at."
MAX_MATCHES = 10


def _open(ctx: typer.Context, program: Optional[str]) -> Workspace:
    app_ctx = ctx.obj
    if not program:
        existing = list_workspaces(base=app_ctx.base, config=app_ctx.config)
        program = existing[0] if len(existing) == 1 else ""
    if not program:
        term.error("no workspace selected: pass -p <program>.")
        raise typer.Exit(2)
    return Workspace.open(program, config=app_ctx.config, base=app_ctx.base)


def _graph(ctx: typer.Context, program: Optional[str], host: str = "") -> Graph:
    require(FEATURE)
    graph = build_graph(_open(ctx, program))
    return graph.subgraph(host) if host else graph


@graph_app.command("summary")
def summary_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    host: str = typer.Option("", "--host", help=_HOST_HELP),
) -> None:
    """Count the nodes of each kind and the edges."""
    graph = _graph(ctx, program, host)
    counts = graph.counts()
    rows = [(kind, str(counts[kind])) for kind in KINDS]
    rows.append(("edges", str(len(graph.edges))))
    term.print_table(
        f"Attack graph ({graph.program}{' / ' + host if host else ''})", ["", "count"], rows
    )
    if not graph.nodes:
        term.info("empty: run recon, import traffic or open a finding first.")


@graph_app.command("paths")
def paths_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    host: str = typer.Option("", "--host", help=_HOST_HELP),
) -> None:
    """Attack paths per playbook, furthest along first, with the next step."""
    graph = _graph(ctx, program, host)
    paths = attack_paths(graph)
    rows = [
        (
            p.stage,
            p.playbook,
            p.severity or "-",
            str(len(p.hosts)),
            str(len(p.endpoints)),
            str(len(p.hypotheses) + len(p.drafts)),
            " ".join(p.findings) or "-",
            p.next,
        )
        for p in paths
    ]
    term.print_table(
        f"Attack paths ({graph.program})",
        ["stage", "playbook", "recon", "hosts", "endpoints", "leads", "findings", "next"],
        rows,
    )
    refuted = sorted({f for p in paths for f in p.refuted})
    if refuted:
        term.info(f"refuted, not counted: {', '.join(refuted)}")


@graph_app.command("node")
def node_cmd(
    ctx: typer.Context,
    node: str = typer.Argument(..., help="Node id, e.g. host:app.acme.com or finding:HK-0001."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Show one node, its attributes and its edges."""
    graph = _graph(ctx, program)
    found = graph.nodes.get(node)
    if found is None:
        matches = [nid for nid in sorted(graph.nodes) if node.lower() in nid.lower()]
        term.error(f"no node {node!r}.")
        for nid in matches[:MAX_MATCHES]:
            term.bullet(nid, "muted")
        raise typer.Exit(2)
    rows = [(k, str(v)) for k, v in sorted(found.attrs.items())]
    term.print_table(f"{found.id}  ({found.kind})", ["attribute", "value"], rows)
    edges = [("->", e.rel, e.dst) for e in graph.outgoing(found.id)]
    edges += [("<-", e.rel, e.src) for e in graph.incoming(found.id)]
    term.print_table("edges", ["", "rel", "node"], edges)


@graph_app.command("export")
def export_cmd(
    ctx: typer.Context,
    fmt: str = typer.Option("json", "--format", "-f", help=f"One of: {', '.join(FORMATS)}."),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write to this file instead of the terminal."
    ),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
    host: str = typer.Option("", "--host", help=_HOST_HELP),
) -> None:
    """Export the graph for Graphviz, Mermaid or your own tooling."""
    if fmt not in FORMATS:
        term.error(f"unknown format {fmt!r} (choose: {', '.join(FORMATS)})")
        raise typer.Exit(2)
    graph = _graph(ctx, program, host)
    text = render(graph, fmt)
    if output is None:
        typer.echo(text, nl=False)
        return
    fs.write_text(output, text)
    term.ok(f"{len(graph.nodes)} nodes, {len(graph.edges)} edges -> {output}")
