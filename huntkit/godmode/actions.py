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

GODMODE_ACTIONS: dict[str, Risk] = {
    TRAFFIC_STORE: Risk.R0,
}


def register() -> None:
    for action, risk in GODMODE_ACTIONS.items():
        register_action(action, risk)


register()
