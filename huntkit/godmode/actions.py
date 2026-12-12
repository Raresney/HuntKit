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

GODMODE_ACTIONS: dict[str, Risk] = {
    TRAFFIC_STORE: Risk.R0,
    AGENT_READ: Risk.R0,
}
_UNSCOPED = {AGENT_READ}


def register() -> None:
    for action, risk in GODMODE_ACTIONS.items():
        register_action(action, risk, scoped=action not in _UNSCOPED)


register()
