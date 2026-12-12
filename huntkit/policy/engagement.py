"""The engagement file: what the program authorises beyond scope.

``<workspace>/engagement.yaml`` is optional. Without it the gateway behaves as
it always has. With it, the operator records the authorization reference and
narrows what HuntKit may do::

    authorization: HackerOne acme, invite of 2026-11-02
    permissions:
      allow: ["recon.*", "verify.probe", "scan.target"]   # default: every action
      deny: ["shots.capture"]
    limits:
      max_risk: R1          # refuse anything above this, approved or not
      per_minute:
        verify.probe: 60    # at most 60 allowed decisions in any 60 s

Patterns use shell globs (``recon.*``). ``deny`` wins over ``allow``. Scope
stays in ``scope/in_scope.txt`` and ``scope/out_scope.txt``.

A file that does not parse, or that has an unknown key or a wrong type, raises
:class:`EngagementError`. The workspace turns that into a gateway that refuses
everything, so a typo can never widen what is allowed.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .risk import Risk

FILENAME = "engagement.yaml"

_TOP = {"authorization", "permissions", "limits"}
_PERMISSIONS = {"allow", "deny"}
_LIMITS = {"max_risk", "per_minute"}


class EngagementError(ValueError):
    """engagement.yaml is unreadable or invalid."""


@dataclass(frozen=True)
class Engagement:
    authorization: str = ""
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    max_risk: Risk = Risk.R3
    per_minute: dict[str, int] = field(default_factory=dict)

    def permits(self, action: str) -> bool:
        if any(fnmatch.fnmatchcase(action, p) for p in self.deny):
            return False
        if not self.allow:
            return True
        return any(fnmatch.fnmatchcase(action, p) for p in self.allow)


def load_engagement(path: Path) -> Engagement | None:
    """Parse ``path``; None when the file does not exist."""
    if not path.exists():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise EngagementError(f"cannot read {path.name}: {exc}") from None
    return parse_engagement({} if data is None else data)


def parse_engagement(data: Any) -> Engagement:
    top = _mapping(data, "engagement", _TOP)
    perms = _mapping(top.get("permissions", {}), "permissions", _PERMISSIONS)
    limits = _mapping(top.get("limits", {}), "limits", _LIMITS)

    authorization = top.get("authorization", "")
    if not isinstance(authorization, str):
        raise EngagementError("authorization must be text")

    max_risk_raw = limits.get("max_risk", "R3")
    try:
        max_risk = Risk[str(max_risk_raw).upper()]
    except KeyError:
        raise EngagementError(f"max_risk must be R0 to R3, not {max_risk_raw!r}") from None

    per_minute_raw = _mapping(limits.get("per_minute", {}), "limits.per_minute", None)
    per_minute: dict[str, int] = {}
    for action, value in per_minute_raw.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise EngagementError(f"per_minute.{action} must be a positive whole number")
        per_minute[str(action)] = value

    return Engagement(
        authorization=authorization.strip(),
        allow=_patterns(perms.get("allow", []), "allow"),
        deny=_patterns(perms.get("deny", []), "deny"),
        max_risk=max_risk,
        per_minute=per_minute,
    )


def _mapping(value: Any, where: str, allowed: set[str] | None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EngagementError(f"{where} must be a mapping")
    if allowed is not None:
        unknown = sorted(str(k) for k in value if k not in allowed)
        if unknown:
            raise EngagementError(f"unknown key in {where}: {', '.join(unknown)}")
    return value


def _patterns(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise EngagementError(f"permissions.{where} must be a list of action patterns")
    return tuple(value)
