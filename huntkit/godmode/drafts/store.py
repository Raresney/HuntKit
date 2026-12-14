"""Workspace storage for Repeater drafts.

One file per draft, ``godmode/drafts/<id>.json``, so the CLI approving one
draft and the bridge delivering another never rewrite the same file.

Every draft is cleared by the policy gateway three times: ``draft.create``
(R0) when it is saved, ``draft.review`` (R0) when the operator approves or
rejects it, and ``draft.deliver`` (R1) when the bridge hands it to Burp. All
three are scoped to the draft's host.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ...core.workspace import Workspace
from ...policy import ActionRequest, Gateway
from ...utils import filesystem as fs
from ..actions import DRAFT_CREATE, DRAFT_DELIVER, DRAFT_REVIEW
from .model import APPROVED, DELIVERED, PROPOSED, REJECTED, Draft, DraftError

ROOT = ("godmode", "drafts")
_ID = re.compile(r"^DR-[0-9a-f]{10}$")

# Which status a draft may move to from each status.
_MOVES = {
    PROPOSED: {APPROVED, REJECTED},
    APPROVED: {REJECTED, DELIVERED},
    REJECTED: {APPROVED},
    DELIVERED: {APPROVED},  # send it to Repeater again
}


@dataclass
class SaveResult:
    added: list[Draft] = field(default_factory=list)
    duplicates: int = 0
    refused: list[str] = field(default_factory=list)


def _folder(ws: Workspace) -> Path:
    return ws.path(*ROOT)


def _file(ws: Workspace, draft_id: str) -> Path:
    if not _ID.match(draft_id):
        raise DraftError(f"not a draft id: {draft_id!r}")
    return _folder(ws) / f"{draft_id}.json"


def _write(ws: Workspace, draft: Draft) -> None:
    fs.ensure_dir(_folder(ws))
    fs.write_text(_file(ws, draft.id), json.dumps(draft.to_dict(), indent=2) + "\n")


def load_draft(ws: Workspace, draft_id: str) -> Draft | None:
    path = _file(ws, draft_id)
    if not path.is_file():
        return None
    return Draft.from_dict(json.loads(path.read_text(encoding="utf-8")))


def load_drafts(ws: Workspace, status: str | None = None) -> list[Draft]:
    folder = _folder(ws)
    if not folder.is_dir():
        return []
    out = []
    for path in sorted(folder.glob("DR-*.json")):
        draft = Draft.from_dict(json.loads(path.read_text(encoding="utf-8")))
        if status is None or draft.status == status:
            out.append(draft)
    return sorted(out, key=lambda d: (d.created, d.id))


def save_drafts(ws: Workspace, gateway: Gateway, actor: str, drafts: Iterable[Draft]) -> SaveResult:
    """Store new drafts the gateway allows; skip ones already stored."""
    result = SaveResult()
    for draft in drafts:
        if _file(ws, draft.id).is_file():
            result.duplicates += 1
            continue
        request = ActionRequest(actor, DRAFT_CREATE, draft.host, {"draft": draft.id})
        decision = gateway.check(request)
        if not decision.allowed:
            result.refused.append(f"{draft.id} ({draft.host}): {decision.reason}")
            continue
        _write(ws, draft)
        gateway.report(request, "stored", draft.id)
        result.added.append(draft)
    return result


def _move(ws: Workspace, draft_id: str, status: str) -> tuple[Draft, Draft]:
    """Check a move without writing it; return the stored draft and the moved one."""
    draft = load_draft(ws, draft_id)
    if draft is None:
        raise DraftError(f"no draft {draft_id}")
    if status != draft.status and status not in _MOVES.get(draft.status, set()):
        raise DraftError(f"{draft_id} is {draft.status}; it cannot become {status}")
    return draft, draft.with_status(status)


def _agent_actors() -> frozenset[str]:
    # Imported here: the agents package imports this module.
    from ..agents.roles import HTTP_ANALYST, HYPOTHESIS, PLANNER, REPEATER

    return frozenset(spec.name for spec in (HTTP_ANALYST, HYPOTHESIS, REPEATER, PLANNER))


def set_status(ws: Workspace, gateway: Gateway, actor: str, draft_id: str, status: str) -> Draft:
    """Approve or reject one draft, or put a delivered one back to approved.

    The gateway decides first and the outcome goes to the audit log. Agents
    cannot review drafts, and delivery is only recorded by ``mark_delivered``.
    """
    if actor in _agent_actors():
        raise DraftError("agents cannot approve or reject drafts; the operator does")
    if status not in (APPROVED, REJECTED):
        raise DraftError(f"status must be {APPROVED} or {REJECTED}, not {status!r}")
    draft, updated = _move(ws, draft_id, status)
    if status == draft.status:
        return draft
    request = ActionRequest(actor, DRAFT_REVIEW, draft.host, {"draft": draft.id, "status": status})
    decision = gateway.check(request)
    if not decision.allowed:
        raise DraftError(f"policy refused the review: {decision.reason}")
    _write(ws, updated)
    gateway.report(request, status, draft.id)
    return updated


def next_deliverable(ws: Workspace, gateway: Gateway, actor: str) -> Draft | None:
    """The oldest approved draft the gateway lets the bridge hand to Burp."""
    for draft in load_drafts(ws, APPROVED):
        request = ActionRequest(actor, DRAFT_DELIVER, draft.host, {"draft": draft.id})
        if gateway.allows(request):
            return draft
    return None


def mark_delivered(ws: Workspace, gateway: Gateway, actor: str, draft_id: str) -> Draft:
    """Record that Burp has the draft. Only an approved draft can be delivered."""
    current = load_draft(ws, draft_id)
    if current is None:
        raise DraftError(f"no draft {draft_id}")
    if current.status != APPROVED:
        raise DraftError(f"{draft_id} is {current.status}, not approved")
    _, draft = _move(ws, draft_id, DELIVERED)
    _write(ws, draft)
    request = ActionRequest(actor, DRAFT_DELIVER, draft.host, {"draft": draft.id})
    gateway.report(request, "delivered", draft.id)
    return draft
