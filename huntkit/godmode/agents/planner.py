"""The planner agent: compose a test plan for one finding.

The planner orders checks that already exist. Each step it returns must point
at a Repeater draft linked to the finding, at an item of a playbook's detection
checklist, or at the baseline; a step that points at nothing known is dropped
with the reason. What the step tells the operator to do comes from that draft
or playbook, never from the model. The model only picks, orders and titles the
steps and writes one line each on what would support or refute the finding.

The plan is written through ``propose_plan``: every step starts as to do, with
no evidence, and a plan that already has progress is never replaced. Marking
steps done, linking evidence and recording a verdict stay with the operator.

Runs are recorded under ``<workspace>/godmode/planner/<id>/``:

    events.jsonl   one line per agent step
    result.json    the finding, step ids written, what was dropped, usage
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ...core.workspace import Workspace
from ...knowledge.playbooks import all_playbooks, get_playbook
from ...utils import filesystem as fs
from ..drafts.model import Draft
from ..drafts.store import load_draft
from ..evidence.model import BASELINE, KINDS, OBSERVATION, TEST, EvidenceError, clean_text
from ..evidence.plan import BASELINE_ACTION, MAX_STEPS
from ..evidence.store import ensure_plan_slot, propose_plan
from .agent import AgentFailed, Event, run_agent
from .budget import BudgetExceeded
from .llm import AgentLLM, ModelCallFailed, SendRefused
from .roles import PLANNER
from .tools import Toolbox

ROOT = ("godmode", "planner")
LINE = 200  # expect / refute length


@dataclass
class Composed:
    playbook: str = ""
    rows: list[dict[str, Any]] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)


def _line(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    return clean_text(value, LINE) if isinstance(value, str) else ""


def _check_number(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _baseline(item: dict[str, Any] | None = None) -> dict[str, Any]:
    item = item or {}
    return {
        "title": _line(item, "title") or "Baseline",
        "kind": BASELINE,
        "action": BASELINE_ACTION,
        "expect": _line(item, "expect"),
        "refute": _line(item, "refute"),
    }


def _split(raw: list[Any]) -> list[Any]:
    """Split a step that cites both a draft and a playbook check into two steps.

    Small models often pair a draft with the checklist item it serves. Each
    half is then checked on its own like any other step.
    """
    out: list[Any] = []
    for item in raw:
        if isinstance(item, dict) and item.get("draft") and item.get("playbook"):
            out.append({k: v for k, v in item.items() if k not in ("playbook", "check")})
            out.append({k: v for k, v in item.items() if k != "draft"})
        else:
            out.append(item)
    return out


def compose(result: dict[str, Any], drafts: dict[str, Draft]) -> Composed:
    """Turn the planner's answer into plan rows; drop and explain the rest."""
    out = Composed()
    raw = result.get("steps")
    if not isinstance(raw, list):
        out.dropped.append("final answer has no steps list")
        return out
    baseline: dict[str, Any] | None = None
    seen: set[tuple[str, str, int]] = set()
    for item in _split(raw[: MAX_STEPS * 2]):
        if not isinstance(item, dict):
            out.dropped.append("step is not an object")
            continue
        kind = str(item.get("kind", "")).strip().lower()
        if kind not in KINDS:
            out.dropped.append(f"step with unknown kind {item.get('kind')!r}")
            continue
        draft_id = str(item.get("draft") or "").strip()
        book_id = str(item.get("playbook") or "").strip().lower()
        expect, refute = _line(item, "expect"), _line(item, "refute")
        row: dict[str, Any]
        key: tuple[str, str, int]
        if draft_id:
            draft = drafts.get(draft_id)
            if draft is None:
                out.dropped.append(f"step cites a draft not linked to the finding: {draft_id!r}")
                continue
            key = ("draft", draft.id, 0)
            row = {
                "title": _line(item, "title") or draft.title,
                "kind": TEST,
                "action": f"Send draft {draft.id} from Repeater.",
                "expect": expect or clean_text(draft.expect, LINE),
                "refute": refute,
                "draft": draft.id,
            }
        elif book_id:
            book = get_playbook(book_id)
            number = _check_number(item.get("check"))
            if book is None:
                out.dropped.append(f"step cites an unknown playbook {book_id!r}")
                continue
            if number is None or not 1 <= number <= len(book.detection):
                out.dropped.append(f"step cites no check {item.get('check')!r} in {book.id}")
                continue
            key = ("playbook", book.id, number)
            row = {
                "title": _line(item, "title") or f"{book.title} check {number}",
                "kind": OBSERVATION if kind == BASELINE else kind,
                "expect": expect,
                "refute": refute,
                "playbook": book.id,
                "check": number - 1,
            }
        elif kind == BASELINE:
            if baseline is None:
                baseline = _baseline(item)
            continue
        else:
            out.dropped.append("step cites no draft and no playbook check")
            continue
        if key in seen:
            out.dropped.append(f"duplicate step for {key[0]} {key[1]}")
            continue
        seen.add(key)
        out.rows.append(row)

    out.rows = [baseline or _baseline(), *out.rows][:MAX_STEPS]
    named = str(result.get("playbook") or "").strip().lower()
    used = [r["playbook"] for r in out.rows if r.get("playbook")]
    if named and get_playbook(named) is not None:
        out.playbook = named
    elif used:
        out.playbook = used[0]
    return out


def playbook_index() -> list[dict[str, Any]]:
    """Playbook ids, titles, summaries and checklist sizes. The checklists
    themselves are read with the ``playbook_checks`` tool."""
    return [
        {"id": b.id, "title": b.title, "summary": b.summary, "checks": len(b.detection)}
        for b in all_playbooks()
    ]


def _draft_inputs(drafts: dict[str, Draft]) -> list[dict[str, Any]]:
    return [
        {
            "id": d.id,
            "title": d.title,
            "method": d.method,
            "url": d.url,
            "rationale": d.rationale,
            "expect": d.expect,
        }
        for d in drafts.values()
    ]


@dataclass
class PlannerRun:
    id: str
    program: str
    finding: str
    started: str
    provider: str
    model: str
    status: str = "running"
    error: str = ""
    playbook: str = ""
    steps: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _new_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"PLN-{stamp}-{secrets.token_hex(2)}"


def run_planner(
    ws: Workspace,
    llm: AgentLLM,
    finding_id: str,
    *,
    replace_existing: bool = False,
    on_event: Event | None = None,
) -> PlannerRun:
    """Ask the planner for a plan and write it. Refuses before any model call
    when the finding is unknown or its plan cannot be replaced."""
    finding = ensure_plan_slot(ws, finding_id, replace_existing=replace_existing)
    drafts = {d.id: d for d in (load_draft(ws, i) for i in finding.drafts) if d is not None}

    run = PlannerRun(
        id=_new_id(),
        program=ws.program,
        finding=finding.id,
        started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        provider=llm.provider.name,
        model=llm.model,
    )
    folder = ws.path(*ROOT, run.id)
    fs.ensure_dir(folder)
    events_path = folder / "events.jsonl"

    def record(event: dict[str, Any]) -> None:
        with events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")
        if on_event is not None:
            on_event(event)

    subject = {
        "id": finding.id,
        "title": finding.title,
        "host": finding.host,
        "hypothesis": finding.hypothesis,
        "severity": finding.severity,
    }
    try:
        raw = run_agent(
            PLANNER,
            "Compose the test plan for this finding.",
            {
                "finding": json.dumps(subject, indent=2),
                "linked drafts": json.dumps(_draft_inputs(drafts), indent=2),
                "playbook index": json.dumps(playbook_index(), indent=2),
            },
            llm,
            Toolbox(ws, llm.gateway, PLANNER.tools),
            on_event=record,
        )
        composed = compose(raw, drafts)
        run.dropped, run.playbook = composed.dropped, composed.playbook
        if len(composed.rows) < 2:
            run.status, run.error = "empty", "no usable step besides the baseline"
        else:
            plan = propose_plan(
                ws,
                llm.gateway,
                PLANNER.name,
                finding.id,
                composed.rows,
                playbook=composed.playbook,
                replace_existing=replace_existing,
            )
            run.steps = [s.id for s in plan.steps]
            run.status = "done"
    except (AgentFailed, BudgetExceeded, SendRefused, ModelCallFailed, EvidenceError) as exc:
        run.status, run.error = "stopped", str(exc)
    finally:
        run.usage = llm.budget.to_dict()
        fs.write_text(folder / "result.json", json.dumps(run.to_dict(), indent=2) + "\n")
    return run
