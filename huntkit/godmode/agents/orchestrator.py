"""Run an investigation: the HTTP analyst, the hypothesis agent, and on request
the Repeater drafter.

Only the analyst browses the traffic with tools. The other two get what they
need in the prompt (see ``context.py``) and answer in one reply each.

The orchestrator owns the budget, the gateway and the record. Results are
written under ``<workspace>/godmode/investigations/<id>/``:

    events.jsonl   one line per step (tool call, tool error, protocol error)
    result.json    observations, hypotheses, draft ids, what was dropped, usage

Drafts themselves are stored with the other drafts, under ``godmode/drafts/``,
as ``proposed``: nothing reaches Burp until the operator approves one.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ...core.workspace import Workspace
from ...utils import filesystem as fs
from ..drafts.store import save_drafts
from ..traffic.model import Exchange
from ..traffic.store import load_endpoints, load_exchanges
from .agent import AgentFailed, Event, run_agent
from .budget import BudgetExceeded
from .context import base_exchanges, endpoint_lines
from .leads import candidate_leads, uncovered_strong_leads
from .llm import AgentLLM, ModelCallFailed, SendRefused
from .roles import (
    HTTP_ANALYST,
    HYPOTHESIS,
    REPEATER,
    check_drafts,
    check_hypotheses,
    check_observations,
)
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
    drafts: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def new_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"INV-{stamp}-{secrets.token_hex(2)}"


def run_investigation(
    ws: Workspace,
    llm: AgentLLM,
    *,
    goal: str = "",
    drafts: bool = False,
    on_event: Event | None = None,
) -> Investigation:
    inventory = load_endpoints(ws)
    endpoints = {ep.key for ep in inventory}
    authed = frozenset(ep.key for ep in inventory if ep.authed)
    if not endpoints:
        raise NoTraffic(f"no imported traffic in '{ws.program}'")
    exchanges = {ex.id: ex for ex in load_exchanges(ws)}
    exchange_ids = set(exchanges)
    leads = candidate_leads(inventory, exchanges.values())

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
            "Judge the candidate leads and report observations." + focus,
            {"candidate leads": "\n".join(json.dumps(lead.to_dict()) for lead in leads)}
            if leads
            else {},
            llm,
            Toolbox(ws, llm.gateway, HTTP_ANALYST.tools),
            on_event=record,
        )
        obs = check_observations(analyst, endpoints, exchange_ids)
        inv.observations, inv.dropped = obs.items, list(obs.dropped)

        # Safety net: a textbook id-in-path IDOR needs no model judgement, so a
        # weak analyst must not be able to drop one. Promote the strongest such
        # leads the analyst did not name, on endpoints that showed a credential
        # (a public one has no session to escalate, see the hypothesis guard).
        covered = {o["endpoint"] for o in inv.observations}
        for lead in uncovered_strong_leads(leads, covered):
            if lead.endpoint in authed:
                inv.observations.append(
                    {
                        "endpoint": lead.endpoint,
                        "note": "rule lead the analyst did not cover: " + "; ".join(lead.signals),
                        "exchange_ids": lead.exchange_ids,
                    }
                )

        if inv.observations:
            named = [o["endpoint"] for o in inv.observations]
            hyp_raw = run_agent(
                HYPOTHESIS,
                "Write testable hypotheses from the analyst's observations." + focus,
                {
                    "analyst observations": json.dumps(inv.observations, indent=2),
                    "endpoint summaries": endpoint_lines(inventory, named),
                },
                llm,
                Toolbox(ws, llm.gateway, HYPOTHESIS.tools),
                on_event=record,
            )
            hyp = check_hypotheses(hyp_raw, endpoints, authed)
            inv.hypotheses = hyp.items
            inv.dropped += hyp.dropped

        if drafts and inv.hypotheses:
            _draft(ws, llm, inv, exchanges, focus, record)
        inv.status = "done"
    except (AgentFailed, BudgetExceeded, SendRefused, ModelCallFailed) as exc:
        inv.status, inv.error = "stopped", str(exc)
    finally:
        inv.usage = llm.budget.to_dict()
        fs.write_text(folder / "result.json", json.dumps(inv.to_dict(), indent=2) + "\n")
    return inv


def _draft(
    ws: Workspace,
    llm: AgentLLM,
    inv: Investigation,
    exchanges: dict[str, Exchange],
    focus: str,
    record: Event,
) -> None:
    raw = run_agent(
        REPEATER,
        "Propose Repeater drafts that test the hypotheses." + focus,
        {
            "hypotheses": json.dumps(inv.hypotheses, indent=2),
            **base_exchanges(inv.hypotheses, inv.observations, exchanges),
        },
        llm,
        Toolbox(ws, llm.gateway, REPEATER.tools),
        on_event=record,
    )
    built, dropped = check_drafts(
        raw,
        exchanges,
        investigation=inv.id,
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    saved = save_drafts(ws, llm.gateway, REPEATER.name, built)
    inv.drafts = [d.id for d in saved.added]
    inv.dropped += dropped + [f"draft refused by policy: {r}" for r in saved.refused]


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
