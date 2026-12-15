"""The evidence store, one folder per finding under ``<workspace>/evidence/``::

    evidence/HK-0001/finding.json        the claim: title, host, hypothesis, drafts
    evidence/HK-0001/verdict.json        the operator's verdict, when there is one
    evidence/HK-0001/plan.json            the test plan, when there is one
    evidence/HK-0001/timeline.json       audit entries about this finding, refreshed on change
    evidence/HK-0001/items/EV-<hash>/    one captured request/response pair:
        item.json                        kind, source, status, SHA-256 of each file
        request.txt                      redacted request
        response.txt                     redacted response, body included

Every write is cleared by the policy gateway and scoped to the finding's host:
``finding.create``, ``evidence.store`` and ``finding.verdict``, all R0 since
HuntKit sends nothing here. Agents have no tool that reaches this module, and
``record_verdict`` refuses an agent actor outright. The one agent write is
``propose_plan``: the planner may write a fresh plan, all steps to do, and
nothing else (it cannot edit steps, mark them done or link evidence).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...core.workspace import Workspace
from ...policy import ActionRequest, AuditLog, Gateway
from ...policy.approvals import fingerprint
from ...utils import filesystem as fs
from ..actions import (
    DRAFT_CREATE,
    DRAFT_DELIVER,
    EVIDENCE_STORE,
    FINDING_CREATE,
    FINDING_VERDICT,
    PLAN_WRITE,
)
from ..agents.roles import HTTP_ANALYST, HYPOTHESIS, PLANNER, REPEATER
from ..drafts.store import load_draft
from .capture import Capture
from .confidence import Assessment, Evidence, assess, sha256
from .model import (
    CONFIRMED,
    FINDING_ID,
    ITEM_ID,
    KINDS,
    SEVERITIES,
    VERDICTS,
    EvidenceError,
    Finding,
    Item,
    Verdict,
    check_indicator,
    clean_text,
)
from .plan import DONE, MAX_STEPS, STEP_STATUSES, Plan, make_step, new_plan

ROOT = "evidence"
FILES = ("request.txt", "response.txt")
AGENT_ACTORS = frozenset(spec.name for spec in (HTTP_ANALYST, HYPOTHESIS, REPEATER, PLANNER))
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
_CLEAR = "clear"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _root(ws: Workspace) -> Path:
    return ws.path(ROOT)


def _folder(ws: Workspace, finding_id: str) -> Path:
    if not FINDING_ID.match(finding_id):
        raise EvidenceError(f"not a finding id: {finding_id!r}")
    return ws.path(ROOT, finding_id)


def _write_json(path: Path, data: Any) -> None:
    fs.write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# --- findings ----------------------------------------------------------------------
def _allocate(ws: Workspace) -> tuple[str, Path]:
    root = fs.ensure_dir(_root(ws))
    taken = [int(p.name[3:]) for p in root.glob("HK-*") if FINDING_ID.match(p.name)]
    number = max(taken, default=0) + 1
    while True:
        finding_id = f"HK-{number:04d}"
        folder = root / finding_id
        try:
            folder.mkdir()
        except FileExistsError:
            number += 1
            continue
        return finding_id, folder


def new_finding(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    *,
    title: str,
    host: str,
    hypothesis: str = "",
    severity: str = "unrated",
    drafts: Iterable[str] = (),
    investigation: str = "",
) -> Finding:
    host = host.strip().lower()
    if not _HOST.match(host):
        raise EvidenceError(f"not a host name: {host!r} (give the host only, no scheme or path)")
    if severity not in SEVERITIES:
        raise EvidenceError(f"unknown severity {severity!r} (choose: {', '.join(SEVERITIES)})")
    finding_id, folder = _allocate(ws)
    request = ActionRequest(actor, FINDING_CREATE, host, {"finding": finding_id})
    decision = gateway.check(request)
    if not decision.allowed:
        folder.rmdir()
        raise EvidenceError(f"policy refused a finding for {host}: {decision.reason}")
    finding = Finding(
        id=finding_id,
        title=clean_text(title) or "untitled",
        host=host,
        hypothesis=clean_text(hypothesis),
        severity=severity,
        created=_now(),
        drafts=tuple(dict.fromkeys(drafts)),
        investigation=clean_text(investigation, 80),
    )
    _write_json(folder / "finding.json", finding.to_dict())
    gateway.report(request, "opened", finding_id)
    write_timeline(ws, finding)
    return finding


def load_finding(ws: Workspace, finding_id: str) -> Finding:
    path = _folder(ws, finding_id) / "finding.json"
    if not path.is_file():
        raise EvidenceError(f"no finding {finding_id}")
    return Finding.from_dict(_read_json(path))


def list_findings(ws: Workspace) -> list[Finding]:
    root = _root(ws)
    if not root.is_dir():
        return []
    out = []
    for path in sorted(root.glob("HK-*/finding.json")):
        if FINDING_ID.match(path.parent.name):
            out.append(Finding.from_dict(_read_json(path)))
    return sorted(out, key=lambda f: int(f.id[3:]))


# --- evidence items ----------------------------------------------------------------
@dataclass
class AddResult:
    added: list[Item] = field(default_factory=list)
    duplicates: int = 0
    refused: list[str] = field(default_factory=list)


def item_id(request_text: str, response_text: str) -> str:
    digest = sha256(f"{request_text}\n\n{response_text}".encode())
    return f"EV-{digest[:10]}"


def add_evidence(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    captures: Iterable[Capture],
    *,
    kind: str,
    note: str = "",
    step: str = "",
) -> AddResult:
    """Store captured pairs as evidence. Each must come from the finding's host.

    With ``step``, the stored items are linked to that plan step and the step
    is marked done.
    """
    if kind not in KINDS:
        raise EvidenceError(f"unknown kind {kind!r} (choose: {', '.join(KINDS)})")
    finding = load_finding(ws, finding_id)
    plan = None
    if step:
        if actor in AGENT_ACTORS:
            raise EvidenceError("agents cannot mark plan steps done; the operator does")
        plan = load_plan(ws, finding_id)
        if plan is None:
            raise EvidenceError(f"{finding_id} has no plan; create one with `evidence plan new`")
        plan.step(step)  # fail before storing anything
    items_dir = _folder(ws, finding_id) / "items"
    result = AddResult()
    for cap in captures:
        ev_id = item_id(cap.request_text, cap.response_text)
        if cap.host != finding.host:
            result.refused.append(f"{ev_id}: {cap.host} is not the finding's host {finding.host}")
            continue
        folder = items_dir / ev_id
        # item.json is written last, so a folder without it is a store that was
        # cut off midway: write it again rather than calling it a duplicate.
        if (folder / "item.json").is_file():
            result.duplicates += 1
            continue
        request = ActionRequest(
            actor, EVIDENCE_STORE, cap.host, {"finding": finding_id, "item": ev_id}
        )
        decision = gateway.check(request)
        if not decision.allowed:
            result.refused.append(f"{ev_id} ({cap.host}): {decision.reason}")
            continue
        texts = dict(zip(FILES, (cap.request_text, cap.response_text), strict=True))
        for name, text in texts.items():
            fs.write_text(folder / name, text)
        item = Item(
            id=ev_id,
            finding=finding_id,
            kind=kind,
            source=cap.exchange.source,
            url=cap.exchange.url,
            method=cap.exchange.method,
            status=cap.exchange.status,
            captured=_now(),
            hashes={name: sha256((folder / name).read_bytes()) for name in FILES},
            note=clean_text(note),
            redactions=cap.redactions,
            truncated=cap.truncated,
        )
        _write_json(folder / "item.json", item.to_dict())
        gateway.report(request, "stored", ev_id)
        result.added.append(item)
    if plan is not None and result.added:
        current = plan.step(step)
        linked = tuple(dict.fromkeys((*current.evidence, *(i.id for i in result.added))))
        _save_plan(
            ws,
            gateway,
            actor,
            finding,
            plan.with_step(replace(current, evidence=linked, status=DONE)),
            "step linked",
        )
    if result.added:
        write_timeline(ws, finding)
    return result


def load_evidence(ws: Workspace, finding_id: str) -> list[Evidence]:
    items_dir = _folder(ws, finding_id) / "items"
    if not items_dir.is_dir():
        return []
    out = []
    for meta in sorted(items_dir.glob("EV-*/item.json")):
        folder = meta.parent
        if not ITEM_ID.match(folder.name):
            continue
        item = Item.from_dict(_read_json(meta))
        files = [folder / name for name in FILES]
        request, response = (p.read_bytes() if p.is_file() else b"" for p in files)
        out.append(Evidence(item, request, response))
    return sorted(out, key=lambda ev: (ev.item.captured, ev.item.id))


# --- verdicts ----------------------------------------------------------------------
def load_verdict(ws: Workspace, finding_id: str) -> Verdict | None:
    path = _folder(ws, finding_id) / "verdict.json"
    return Verdict.from_dict(_read_json(path)) if path.is_file() else None


def record_verdict(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    verdict: str | None,
    *,
    indicator: str = "",
    note: str = "",
) -> Verdict | None:
    """Set the operator's verdict, or clear it with ``verdict=None``.

    A verdict alone never makes a finding Confirmed: ``assess`` still checks
    the indicator against the stored responses.
    """
    if actor in AGENT_ACTORS:
        raise EvidenceError("agents cannot record verdicts; the operator does")
    if verdict is not None and verdict not in VERDICTS:
        raise EvidenceError(f"unknown verdict {verdict!r} (choose: {', '.join(VERDICTS)})")
    if verdict == CONFIRMED:
        indicator = check_indicator(indicator)
    elif indicator:
        raise EvidenceError("only a confirmed verdict takes an indicator")
    finding = load_finding(ws, finding_id)
    request = ActionRequest(
        actor, FINDING_VERDICT, finding.host, {"finding": finding_id, "verdict": verdict or _CLEAR}
    )
    decision = gateway.check(request)
    if not decision.allowed:
        raise EvidenceError(f"policy refused the verdict: {decision.reason}")
    path = _folder(ws, finding_id) / "verdict.json"
    record = None
    if verdict is None:
        path.unlink(missing_ok=True)
    else:
        record = Verdict(verdict, actor, _now(), indicator, clean_text(note))
        _write_json(path, record.to_dict())
    gateway.report(request, verdict or "cleared", finding_id)
    write_timeline(ws, finding)
    return record


# --- test plans --------------------------------------------------------------------
def load_plan(ws: Workspace, finding_id: str) -> Plan | None:
    path = _folder(ws, finding_id) / "plan.json"
    return Plan.from_dict(_read_json(path)) if path.is_file() else None


def _save_plan(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding: Finding,
    plan: Plan,
    outcome: str,
    *,
    proposal: bool = False,
) -> Plan:
    if actor in AGENT_ACTORS and not (proposal and actor == PLANNER.name):
        raise EvidenceError("agents cannot change a test plan; the operator does")
    request = ActionRequest(actor, PLAN_WRITE, finding.host, {"finding": finding.id})
    decision = gateway.check(request)
    if not decision.allowed:
        raise EvidenceError(f"policy refused the plan change: {decision.reason}")
    _write_json(_folder(ws, finding.id) / "plan.json", plan.to_dict())
    gateway.report(request, outcome, finding.id)
    return plan


def create_plan(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    *,
    playbook: str = "",
    replace_started: bool = False,
) -> Plan:
    """Write the skeleton plan. A plan with progress is kept unless told otherwise."""
    finding = load_finding(ws, finding_id)
    current = load_plan(ws, finding_id)
    if current is not None and current.started and not replace_started:
        raise EvidenceError(
            f"{finding_id} already has a plan with progress; pass --replace to start over"
        )
    drafts = [d for d in (load_draft(ws, i) for i in finding.drafts) if d is not None]
    plan = replace(new_plan(finding, drafts, playbook=playbook, created=_now()), author=actor)
    _save_plan(ws, gateway, actor, finding, plan, "plan created")
    write_timeline(ws, finding)
    return plan


def ensure_plan_slot(ws: Workspace, finding_id: str, *, replace_existing: bool = False) -> Finding:
    """Check the planner may write a plan for this finding; return the finding.

    A plan with progress is never replaced by the planner. An untouched plan is
    replaced only when the operator asks for it.
    """
    finding = load_finding(ws, finding_id)
    current = load_plan(ws, finding_id)
    if current is not None:
        if current.started:
            raise EvidenceError(
                f"{finding_id} already has a plan with progress; the planner never replaces it"
            )
        if not replace_existing:
            raise EvidenceError(f"{finding_id} already has a plan; pass --replace to swap it")
    return finding


def propose_plan(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    rows: Iterable[dict[str, Any]],
    *,
    playbook: str = "",
    replace_existing: bool = False,
) -> Plan:
    """Write a plan the planner agent composed. Every step starts as to do."""
    if actor != PLANNER.name:
        raise EvidenceError("only the planner agent proposes plans; operators use `plan new`")
    finding = ensure_plan_slot(ws, finding_id, replace_existing=replace_existing)
    steps = tuple(make_step(n, **row) for n, row in enumerate(list(rows)[:MAX_STEPS], start=1))
    plan = Plan(finding=finding.id, created=_now(), playbook=playbook, steps=steps, author=actor)
    _save_plan(ws, gateway, actor, finding, plan, "plan proposed", proposal=True)
    write_timeline(ws, finding)
    return plan


def add_step(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    *,
    title: str,
    kind: str,
    action: str = "",
    expect: str = "",
    refute: str = "",
) -> Plan:
    finding = load_finding(ws, finding_id)
    plan = load_plan(ws, finding_id)
    if plan is None:
        raise EvidenceError(f"{finding_id} has no plan; create one with `evidence plan new`")
    updated = plan.add(title=title, kind=kind, action=action, expect=expect, refute=refute)
    return _save_plan(ws, gateway, actor, finding, updated, "step added")


def update_step(
    ws: Workspace,
    gateway: Gateway,
    actor: str,
    finding_id: str,
    step_id: str,
    *,
    status: str | None = None,
    action: str | None = None,
    expect: str | None = None,
    refute: str | None = None,
    note: str | None = None,
) -> Plan:
    """Edit one step. Only the fields given change."""
    if status is not None and status not in STEP_STATUSES:
        raise EvidenceError(f"unknown status {status!r} (choose: {', '.join(STEP_STATUSES)})")
    finding = load_finding(ws, finding_id)
    plan = load_plan(ws, finding_id)
    if plan is None:
        raise EvidenceError(f"{finding_id} has no plan; create one with `evidence plan new`")
    step = plan.step(step_id)
    updated = plan.with_step(
        replace(
            step,
            status=step.status if status is None else status,
            action=step.action if action is None else clean_text(action),
            expect=step.expect if expect is None else clean_text(expect),
            refute=step.refute if refute is None else clean_text(refute),
            note=step.note if note is None else clean_text(note),
        )
    )
    _save_plan(ws, gateway, actor, finding, updated, "step updated")
    write_timeline(ws, finding)
    return updated


# --- assessment and timeline -------------------------------------------------------
def assess_finding(ws: Workspace, finding_id: str) -> tuple[Finding, list[Evidence], Assessment]:
    finding = load_finding(ws, finding_id)
    evidence = load_evidence(ws, finding_id)
    return finding, evidence, assess(finding, evidence, load_verdict(ws, finding_id))


def _fingerprints(finding: Finding, item_ids: Iterable[str]) -> set[str]:
    host, fid = finding.host, finding.id
    fps = {
        fingerprint(FINDING_CREATE, host, {"finding": fid}),
        fingerprint(PLAN_WRITE, host, {"finding": fid}),
    }
    for verdict in (*VERDICTS, _CLEAR):
        fps.add(fingerprint(FINDING_VERDICT, host, {"finding": fid, "verdict": verdict}))
    for ev_id in item_ids:
        fps.add(fingerprint(EVIDENCE_STORE, host, {"finding": fid, "item": ev_id}))
    for draft in finding.drafts:
        for action in (DRAFT_CREATE, DRAFT_DELIVER):
            fps.add(fingerprint(action, host, {"draft": draft}))
    return fps


def timeline(ws: Workspace, finding: Finding) -> list[dict[str, Any]]:
    """Audit entries about this finding, its evidence and its drafts, oldest first.

    An entry belongs here when its evidence id is one of ours, or when its
    parameter fingerprint matches a request this store or the drafts store
    would have made for the finding.
    """
    items_dir = _folder(ws, finding.id) / "items"
    item_ids = [p.name for p in items_dir.glob("EV-*")] if items_dir.is_dir() else []
    ids = {finding.id, *item_ids, *finding.drafts}
    fps = _fingerprints(finding, item_ids)
    keep = (
        "ts",
        "kind",
        "actor",
        "action",
        "target",
        "allowed",
        "reason",
        "outcome",
        "evidence_id",
    )
    out: list[dict[str, Any]] = []
    for entry in AuditLog(ws.path("audit.jsonl")).entries():
        if entry.get("evidence_id") in ids or entry.get("params_fp") in fps:
            out.append({k: entry[k] for k in keep if k in entry})
    return out


def write_timeline(ws: Workspace, finding: Finding) -> None:
    _write_json(_folder(ws, finding.id) / "timeline.json", timeline(ws, finding))
