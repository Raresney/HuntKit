"""What the operator can change from the dashboard.

Three actions, the same ones the CLI offers, each a thin call into the store
the CLI uses, so the same rules apply: a draft moves only along the allowed
status changes, a confirmed verdict needs an indicator and still has to be
backed by evidence, and verdicts and plan edits go through the policy
gateway and the audit log as ``operator``. Nothing here sends traffic.

Each action checks the license feature its CLI command needs, takes a small
JSON object, and returns the fresh view data for the page to redraw.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ...core.workspace import Workspace
from ..drafts.model import APPROVED, REJECTED, DraftError
from ..drafts.store import set_status
from ..evidence.model import FINDING_ID, VERDICTS, EvidenceError
from ..evidence.plan import STEP_STATUSES
from ..evidence.store import record_verdict, update_step
from ..licensing import gate
from . import data

ACTOR = "operator"
CLEAR = "clear"
MAX_TEXT = 2000


class ActionError(ValueError):
    """The action was refused; the message is safe to show the operator."""


class NotLicensed(ActionError):
    """The license does not include the feature behind this action."""


def _licensed(feature: str) -> None:
    if not gate.current_state().grants(feature):
        raise NotLicensed(f"your license does not include {feature}")


def _str(payload: dict[str, Any], key: str, *, required: bool = True) -> str:
    value = payload.get(key, "")
    if not isinstance(value, str):
        raise ActionError(f"{key} must be text")
    value = value.strip()
    if required and not value:
        raise ActionError(f"{key} is required")
    if len(value) > MAX_TEXT:
        raise ActionError(f"{key} is longer than {MAX_TEXT} characters")
    return value


def _finding_id(payload: dict[str, Any]) -> str:
    finding_id = _str(payload, "finding")
    if not FINDING_ID.match(finding_id):
        raise data.NotFound(finding_id)
    return finding_id


def draft_status(ws: Workspace, payload: dict[str, Any]) -> Any:
    """Approve or reject one draft, like `godmode drafts approve|reject`."""
    _licensed("ai_agents")
    status = _str(payload, "status")
    if status not in (APPROVED, REJECTED):
        raise ActionError(f"status must be {APPROVED} or {REJECTED}")
    try:
        set_status(ws, _str(payload, "id"), status)
    except DraftError as exc:
        raise ActionError(str(exc)) from exc
    return data.drafts(ws)


def verdict(ws: Workspace, payload: dict[str, Any]) -> Any:
    """Record or clear the operator's verdict, like `godmode evidence verdict`."""
    _licensed("evidence_engine")
    finding_id = _finding_id(payload)
    value = _str(payload, "verdict")
    if value != CLEAR and value not in VERDICTS:
        raise ActionError(f"verdict must be one of {', '.join((*VERDICTS, CLEAR))}")
    try:
        record_verdict(
            ws,
            ws.gateway(),
            ACTOR,
            finding_id,
            None if value == CLEAR else value,
            indicator=_str(payload, "indicator", required=False),
            note=_str(payload, "note", required=False),
        )
    except EvidenceError as exc:
        raise ActionError(str(exc)) from exc
    return data.finding(ws, finding_id)


def plan_step(ws: Workspace, payload: dict[str, Any]) -> Any:
    """Set a plan step's status and note, like `godmode evidence plan step`."""
    _licensed("advanced_testing")
    finding_id = _finding_id(payload)
    status = _str(payload, "status")
    if status not in STEP_STATUSES:
        raise ActionError(f"status must be one of {', '.join(STEP_STATUSES)}")
    note = _str(payload, "note", required=False) if "note" in payload else None
    try:
        update_step(
            ws, ws.gateway(), ACTOR, finding_id, _str(payload, "step"), status=status, note=note
        )
    except EvidenceError as exc:
        raise ActionError(str(exc)) from exc
    return data.finding(ws, finding_id)


Action = Callable[[Workspace, dict[str, Any]], Any]

ACTIONS: dict[str, Action] = {
    "/api/actions/draft-status": draft_status,
    "/api/actions/verdict": verdict,
    "/api/actions/plan-step": plan_step,
}
