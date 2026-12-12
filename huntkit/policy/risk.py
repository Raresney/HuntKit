"""Risk levels, fixed per action type.

The level of an action comes from this table and never from whoever asks for
the action, so a caller cannot lower its own risk. An action that is not in
the table is refused.

Most actions point at a program target, so the gateway checks scope first.
A few send data somewhere that is not a target (an LLM endpoint, for example);
those are listed in ``UNSCOPED`` and skip the scope check, never the risk and
approval checks.

Add-on packages extend the table with :func:`register_action`. They can add
new actions but cannot change the level of one that is already registered.
"""

from __future__ import annotations

import re
from enum import IntEnum


class Risk(IntEnum):
    R0 = 0  # offline: reads local files only
    R1 = 1  # low-impact recon: bounded requests the program scope allows
    R2 = 2  # controlled active test or data egress: needs an approval
    R3 = 3  # destructive: blocked unless the gateway is built to allow it


ACTION_RISK: dict[str, Risk] = {
    "ai.cloud_send": Risk.R2,
    "ai.local_send": Risk.R0,
    "enrich.lookup": Risk.R1,
    "enrich.probe": Risk.R1,
    "monitor.seed": Risk.R1,
    "recon.seed": Risk.R1,
    "recon.store": Risk.R0,
    "scan.target": Risk.R1,
    "shots.capture": Risk.R1,
    "verify.probe": Risk.R1,
}


# Actions whose target is not a program asset, so scope does not apply.
UNSCOPED: set[str] = {"ai.cloud_send", "ai.local_send"}

_ACTION_NAME = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


class UnknownAction(KeyError):
    """The action has no entry in the risk table."""


def risk_for(action: str, table: dict[str, Risk] | None = None) -> Risk:
    table = ACTION_RISK if table is None else table
    try:
        return table[action]
    except KeyError:
        raise UnknownAction(action) from None


def is_scoped(action: str) -> bool:
    """True when the gateway must check the action's target against scope."""
    return action not in UNSCOPED


def register_action(action: str, risk: Risk, *, scoped: bool = True) -> None:
    """Add ``action`` to the risk table at level ``risk``.

    Names are dotted lowercase, such as ``traffic.store``. Pass
    ``scoped=False`` only for an action whose target is not a program asset.
    Registering the same action again with the same level and scoping does
    nothing; anything else raises ``ValueError``, so an add-on cannot change
    an action set by core or by another add-on.
    """
    if not isinstance(risk, Risk):
        raise TypeError(f"risk must be a Risk, not {type(risk).__name__}")
    if not _ACTION_NAME.match(action):
        raise ValueError(f"invalid action name: {action!r} (expected e.g. 'traffic.store')")
    current = ACTION_RISK.get(action)
    if current is None:
        ACTION_RISK[action] = risk
        if not scoped:
            UNSCOPED.add(action)
        return
    if current is not risk:
        raise ValueError(f"{action} is already registered at {current.name}")
    if is_scoped(action) != scoped:
        raise ValueError(f"{action} is already registered with scoped={is_scoped(action)}")
