"""`huntkit godmode evidence`: findings, captured evidence, verdicts, confidence."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from ...core.workspace import Workspace, list_workspaces
from ...utils import terminal as term
from ..drafts.model import DraftError
from ..drafts.store import load_draft
from ..licensing.gate import require
from ..traffic.importers import TrafficImportError, read_export
from .capture import captures_from_burp
from .confidence import CRITERIA, Confidence
from .model import KINDS, OBSERVATION, SEVERITIES, VERDICTS, EvidenceError
from .store import (
    add_evidence,
    assess_finding,
    list_findings,
    load_verdict,
    new_finding,
    record_verdict,
    timeline,
)

evidence_app = typer.Typer(
    no_args_is_help=True,
    help="Evidence store: findings, captured requests and responses, verdicts, confidence.",
)

FEATURE = "evidence_engine"
ACTOR = "operator"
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


def _fail(exc: Exception) -> typer.Exit:
    term.error(str(exc))
    return typer.Exit(2)


@evidence_app.command("criteria")
def criteria_cmd() -> None:
    """What each confidence level needs."""
    require(FEATURE)
    rows = [(level.label, CRITERIA[level]) for level in Confidence]
    term.print_table(
        "Confidence criteria (each level needs the ones above)", ["level", "needs"], rows
    )


@evidence_app.command("new")
def new_cmd(
    ctx: typer.Context,
    title: Optional[str] = typer.Option(None, "--title", "-t", help="Short name for the finding."),
    host: Optional[str] = typer.Option(None, "--host", help="Host the finding is about."),
    hypothesis: Optional[str] = typer.Option(None, "--hypothesis", help="What you think is wrong."),
    severity: str = typer.Option("unrated", "--severity", help=f"One of: {', '.join(SEVERITIES)}."),
    draft: Optional[str] = typer.Option(
        None, "--draft", "-d", help="Start from a Repeater draft: its host, title and hypothesis."
    ),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Open a finding."""
    require(FEATURE)
    ws = _open(ctx, program)
    drafts: list[str] = []
    investigation = ""
    if draft:
        try:
            found = load_draft(ws, draft)
        except DraftError as exc:
            raise _fail(exc) from exc
        if found is None:
            raise _fail(EvidenceError(f"no draft {draft} in '{ws.program}'"))
        host = host or found.host
        title = title or found.title
        hypothesis = hypothesis or found.hypothesis
        drafts.append(found.id)
        investigation = found.investigation
    if not host:
        raise _fail(EvidenceError("pass --host, or --draft to take the host from a draft"))
    try:
        finding = new_finding(
            ws,
            ws.gateway(),
            ACTOR,
            title=title or "",
            host=host,
            hypothesis=hypothesis or "",
            severity=severity,
            drafts=drafts,
            investigation=investigation,
        )
    except EvidenceError as exc:
        raise _fail(exc) from exc
    term.ok(f"{finding.id} opened for {finding.host}: {finding.title}")
    term.info(
        f"Add evidence: huntkit godmode evidence add {finding.id} <burp-items.xml> --kind baseline|test"
    )


@evidence_app.command("add")
def add_cmd(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="Finding id, HK-NNNN."),
    path: Path = typer.Argument(..., exists=True, dir_okay=False, help='Burp "Save items" XML.'),
    kind: str = typer.Option(OBSERVATION, "--kind", "-k", help=f"One of: {', '.join(KINDS)}."),
    note: str = typer.Option("", "--note", "-n", help="What this evidence shows."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Store requests and responses saved from Burp as evidence. Redacted first."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        captures = captures_from_burp(read_export(path))
        result = add_evidence(ws, ws.gateway(), ACTOR, finding_id, captures, kind=kind, note=note)
    except (EvidenceError, TrafficImportError) as exc:
        raise _fail(exc) from exc
    for item in result.added:
        cut = " (truncated)" if item.truncated else ""
        term.ok(f"{item.id} {item.kind}: {item.method} {item.url} -> {item.status}{cut}")
    if result.duplicates:
        term.info(f"{result.duplicates} already stored")
    for line in result.refused:
        term.warn(f"refused {line}")
    if not captures:
        term.warn(f"no items in {path.name}")
    if result.refused and not result.added:
        raise typer.Exit(1)


@evidence_app.command("list")
def list_cmd(
    ctx: typer.Context,
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """List findings with their confidence."""
    require(FEATURE)
    ws = _open(ctx, program)
    rows = []
    for finding in list_findings(ws):
        _, evidence, result = assess_finding(ws, finding.id)
        flag = " !" if result.tampered else ""
        rows.append(
            (
                finding.id,
                result.status,
                result.confidence.label + flag,
                finding.severity,
                str(len(evidence)),
                finding.host,
                finding.title,
            )
        )
    term.print_table(
        f"Findings ({ws.program})",
        ["id", "status", "confidence", "severity", "items", "host", "title"],
        rows,
    )
    if any(r[2].endswith("!") for r in rows):
        term.warn("! marks evidence whose files changed after capture.")


@evidence_app.command("show")
def show_cmd(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="Finding id, HK-NNNN."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Show a finding, its evidence and why it has its confidence."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        finding, evidence, result = assess_finding(ws, finding_id)
        verdict = load_verdict(ws, finding_id)
    except EvidenceError as exc:
        raise _fail(exc) from exc
    term.print_table(
        finding.id,
        ["field", "value"],
        [
            ("title", finding.title),
            ("host", finding.host),
            ("hypothesis", finding.hypothesis),
            ("severity", finding.severity),
            ("status", result.status),
            ("confidence", result.confidence.label),
            ("verdict", f"{verdict.verdict} by {verdict.actor}" if verdict else "none"),
            ("indicator", verdict.indicator if verdict else ""),
            ("drafts", ", ".join(finding.drafts)),
        ],
    )
    rows = [
        (
            ev.item.id,
            ev.item.kind,
            f"{ev.item.method} {ev.item.url}",
            str(ev.item.status or ""),
            "yes" if ev.intact else "NO",
            ev.item.note,
        )
        for ev in evidence
    ]
    term.print_table("Evidence", ["id", "kind", "request", "status", "intact", "note"], rows)
    for reason in result.reasons:
        term.info(reason)


@evidence_app.command("timeline")
def timeline_cmd(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="Finding id, HK-NNNN."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Audit entries about a finding, its evidence and its drafts."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        finding, _, _ = assess_finding(ws, finding_id)
    except EvidenceError as exc:
        raise _fail(exc) from exc
    rows = []
    for e in timeline(ws, finding):
        if e.get("kind") == "decision":
            what = "allowed" if e.get("allowed") else f"refused: {e.get('reason', '')}"
        else:
            what = str(e.get("outcome", ""))
        rows.append(
            (e.get("ts", ""), e.get("actor", ""), e.get("action", ""), e.get("target", ""), what)
        )
    term.print_table(
        f"Timeline {finding.id}", ["time", "actor", "action", "target", "result"], rows
    )


@evidence_app.command("verdict")
def verdict_cmd(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="Finding id, HK-NNNN."),
    verdict: str = typer.Argument(..., help=f"One of: {', '.join(VERDICTS)}, clear."),
    indicator: str = typer.Option(
        "",
        "--indicator",
        "-i",
        help="For confirmed: text the test response shows and the baseline does not.",
    ),
    note: str = typer.Option("", "--note", "-n", help="Why."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Record your verdict. Confirmed still needs the evidence to back it."""
    require(FEATURE)
    ws = _open(ctx, program)
    value = None if verdict == "clear" else verdict
    try:
        record_verdict(ws, ws.gateway(), ACTOR, finding_id, value, indicator=indicator, note=note)
        _, _, result = assess_finding(ws, finding_id)
    except EvidenceError as exc:
        raise _fail(exc) from exc
    term.ok(f"{finding_id} verdict {verdict}; confidence {result.confidence.label}")
    if value and result.status != value:
        for reason in result.reasons[-1:]:
            term.warn(reason)


@evidence_app.command("verify")
def verify_cmd(
    ctx: typer.Context,
    finding_id: str = typer.Argument(..., help="Finding id, HK-NNNN."),
    program: Optional[str] = typer.Option(None, "--program", "-p", help=_PROGRAM_HELP),
) -> None:
    """Check every evidence file against its recorded SHA-256."""
    require(FEATURE)
    ws = _open(ctx, program)
    try:
        _, evidence, result = assess_finding(ws, finding_id)
    except EvidenceError as exc:
        raise _fail(exc) from exc
    if result.tampered:
        term.error(f"changed after capture: {', '.join(result.tampered)}")
        raise typer.Exit(1)
    term.ok(f"{len(evidence)} item(s) match their hashes")
