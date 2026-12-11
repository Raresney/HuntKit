"""Risk levels, fixed per action type.

The level of an action comes from this table and never from whoever asks for
the action, so a caller cannot lower its own risk. An action that is not in
the table is refused.
"""

from __future__ import annotations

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


class UnknownAction(KeyError):
    """The action has no entry in the risk table."""


def risk_for(action: str, table: dict[str, Risk] | None = None) -> Risk:
    table = ACTION_RISK if table is None else table
    try:
        return table[action]
    except KeyError:
        raise UnknownAction(action) from None
