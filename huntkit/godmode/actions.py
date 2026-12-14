"""God Mode actions in the policy gateway's risk table.

The core gateway refuses any action it has no risk level for, so God Mode
registers its own here. ``register_action`` will not change a level that is
already set, so nothing in this file can lower a core action.
"""

from __future__ import annotations

from ..policy import Risk, register_action

# Store captured traffic in the workspace. Offline: the requests were already
# sent by the browser or by Burp, and HuntKit sends nothing.
TRAFFIC_STORE = "traffic.store"

# An agent reads stored workspace data through one of its read-only tools.
# The target is the tool name, not a program asset, so scope does not apply.
AGENT_READ = "agent.read"

# Save a proposed Repeater draft. Offline, but scoped to the draft's host so a
# draft for a host the program does not cover is never stored.
DRAFT_CREATE = "draft.create"

# Hand an approved draft to Burp Repeater through the bridge. HuntKit still
# sends nothing to the target: the operator sends the request from Burp. R1
# because the request is now one click from the target, and scope is checked
# again at delivery in case it changed after approval.
DRAFT_DELIVER = "draft.deliver"

# The operator approves or rejects a draft. Offline, scoped to the draft's host,
# so an engagement file can forbid approvals and every review is in the audit log.
DRAFT_REVIEW = "draft.review"

# Open a finding in the evidence store. Offline, scoped to the finding's host.
FINDING_CREATE = "finding.create"

# Store a captured request and response as evidence for a finding. Offline:
# the operator already sent the request, from Burp. Scoped to the item's host.
EVIDENCE_STORE = "evidence.store"

# Record the operator's verdict on a finding. Offline, scoped to its host.
FINDING_VERDICT = "finding.verdict"

# Write a finding's test plan: create it, edit a step, link evidence to a step.
# Offline guidance, scoped to the finding's host.
PLAN_WRITE = "plan.write"

GODMODE_ACTIONS: dict[str, Risk] = {
    TRAFFIC_STORE: Risk.R0,
    AGENT_READ: Risk.R0,
    DRAFT_CREATE: Risk.R0,
    DRAFT_DELIVER: Risk.R1,
    DRAFT_REVIEW: Risk.R0,
    FINDING_CREATE: Risk.R0,
    EVIDENCE_STORE: Risk.R0,
    FINDING_VERDICT: Risk.R0,
    PLAN_WRITE: Risk.R0,
}
_UNSCOPED = {AGENT_READ}


def register() -> None:
    for action, risk in GODMODE_ACTIONS.items():
        register_action(action, risk, scoped=action not in _UNSCOPED)


register()
