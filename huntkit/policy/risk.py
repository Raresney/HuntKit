"""Risk levels, fixed per action type.

The level of an action comes from this table and never from whoever asks for
the action, so a caller cannot lower its own risk. An action that is not in
the table is refused.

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
    "enrich.lookup": Risk.R1,
    "enrich.probe": Risk.R1,
    "monitor.seed": Risk.R1,
    "recon.seed": Risk.R1,
    "recon.store": Risk.R0,
    "scan.target": Risk.R1,
    "shots.capture": Risk.R1,
    "verify.probe": Risk.R1,
}


_ACTION_NAME = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


class UnknownAction(KeyError):
    """The action has no entry in the risk table."""


def risk_for(action: str, table: dict[str, Risk] | None = None) -> Risk:
    table = ACTION_RISK if table is None else table
    try:
        return table[action]
    except KeyError:
        raise UnknownAction(action) from None


def register_action(action: str, risk: Risk) -> None:
    """Add ``action`` to the risk table at level ``risk``.

    Names are dotted lowercase, such as ``traffic.store``. Registering the same
    action at the same level again does nothing; a different level raises
    ``ValueError``, so an add-on cannot lower (or raise) a level set by core or
    by another add-on.
    """
    if not isinstance(risk, Risk):
        raise TypeError(f"risk must be a Risk, not {type(risk).__name__}")
    if not _ACTION_NAME.match(action):
        raise ValueError(f"invalid action name: {action!r} (expected e.g. 'traffic.store')")
    current = ACTION_RISK.get(action)
    if current is None:
        ACTION_RISK[action] = risk
    elif current is not risk:
        raise ValueError(f"{action} is already registered at {current.name}")
