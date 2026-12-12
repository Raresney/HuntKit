"""Run an investigation: the HTTP analyst, then the hypothesis agent.

The orchestrator owns the budget, the gateway and the record. Results are
written under ``<workspace>/godmode/investigations/<id>/``:

    events.jsonl   one line per step (tool call, tool error, protocol error)
    result.json    observations, hypotheses, what was dropped, usage
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ...core.workspace import Workspace
from ...utils import filesystem as fs
from ..traffic.store import load_endpoints, load_exchanges
from .agent import AgentFailed, Event, run_agent
from .budget import BudgetExceeded
from .llm import AgentLLM, SendRefused
from .roles import HTTP_ANALYST, HYPOTHESIS, check_hypotheses, check_observations
from .tools import Toolbox

ROOT = ("godmode", "investigations")


class NoTraffic(RuntimeError):
    """The workspace has no imported traffic to investigate."""


@dataclass
class Investigation:
    id: str
    program: str
    started: str
    provider: str
    model: str
    status: str = "running"
    error: str = ""
    observations: list[dict[str, Any]] = field(default_factory=list)
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def new_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"INV-{stamp}-{secrets.token_hex(2)}"


def run_investigation(
    ws: Workspace, llm: AgentLLM, *, goal: str = "", on_event: Event | None = None
) -> Investigation:
    endpoints = {ep.key for ep in load_endpoints(ws)}
    if not endpoints:
        raise NoTraffic(f"no imported traffic in '{ws.program}'")
    exchange_ids = {ex.id for ex in load_exchanges(ws)}

    inv = Investigation(
        id=new_id(),
        program=ws.program,
        started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        provider=llm.provider.name,
        model=llm.model,
    )
    folder = ws.path(*ROOT, inv.id)
    fs.ensure_dir(folder)
    events_path = folder / "events.jsonl"

    def record(event: dict[str, Any]) -> None:
        with events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")
        if on_event is not None:
            on_event(event)

    focus = f" Operator focus: {goal}" if goal else ""
    try:
        analyst = run_agent(
            HTTP_ANALYST,
            "Survey the captured traffic and report observations." + focus,
            {},
            llm,
            Toolbox(ws, llm.gateway, HTTP_ANALYST.tools),
            on_event=record,
        )
        obs = check_observations(analyst, endpoints, exchange_ids)
        inv.observations, inv.dropped = obs.items, list(obs.dropped)

        if inv.observations:
            hyp_raw = run_agent(
                HYPOTHESIS,
                "Write testable hypotheses from the analyst's observations." + focus,
                {"analyst observations": json.dumps(inv.observations, indent=2)},
                llm,
                Toolbox(ws, llm.gateway, HYPOTHESIS.tools),
                on_event=record,
            )
            hyp = check_hypotheses(hyp_raw, endpoints)
            inv.hypotheses = hyp.items
            inv.dropped += hyp.dropped
        inv.status = "done"
    except (AgentFailed, BudgetExceeded, SendRefused) as exc:
        inv.status, inv.error = "stopped", str(exc)
    finally:
        inv.usage = llm.budget.to_dict()
        fs.write_text(folder / "result.json", json.dumps(inv.to_dict(), indent=2) + "\n")
    return inv


def list_investigations(ws: Workspace) -> list[dict[str, Any]]:
    root = ws.path(*ROOT)
    if not root.is_dir():
        return []
    out = []
    for folder in sorted(root.iterdir()):
        result = folder / "result.json"
        if result.is_file():
            out.append(json.loads(result.read_text(encoding="utf-8")))
    return out


def load_investigation(ws: Workspace, inv_id: str) -> dict[str, Any] | None:
    for inv in list_investigations(ws):
        if inv["id"] == inv_id:
            return inv
    return None
