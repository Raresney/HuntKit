"""Workspace storage for Repeater drafts.

One file per draft, ``godmode/drafts/<id>.json``, so the CLI approving one
draft and the bridge delivering another never rewrite the same file.

Every draft is cleared by the policy gateway twice: ``draft.create`` (R0)
when it is saved, and ``draft.deliver`` (R1) when the bridge hands it to Burp.
Both are scoped to the draft's host.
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
from ..actions import DRAFT_CREATE, DRAFT_DELIVER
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


def set_status(ws: Workspace, draft_id: str, status: str) -> Draft:
    """Move one draft to ``status``; raise DraftError for an unknown id or a bad move."""
    draft = load_draft(ws, draft_id)
    if draft is None:
        raise DraftError(f"no draft {draft_id}")
    if status == draft.status:
        return draft
    if status not in _MOVES.get(draft.status, set()):
        raise DraftError(f"{draft_id} is {draft.status}; it cannot become {status}")
    updated = draft.with_status(status)
    _write(ws, updated)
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
    draft = set_status(ws, draft_id, DELIVERED)
    request = ActionRequest(actor, DRAFT_DELIVER, draft.host, {"draft": draft.id})
    gateway.report(request, "delivered", draft.id)
    return draft
