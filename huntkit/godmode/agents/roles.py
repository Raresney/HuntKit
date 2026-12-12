"""The two first agents and the checks applied to what they return.

Agent output is treated as a claim, not a fact: every endpoint key and exchange
id it cites must exist in the workspace, or the item is dropped. Hypotheses
can say Low or Medium confidence and nothing higher; raising confidence needs
stored evidence, which is G5 work, and an agent cannot do it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .agent import AgentSpec

HTTP_ANALYST = AgentSpec(
    name="http-analyst",
    instructions=(
        "Role: HTTP analyst. Read the endpoint inventory and request samples and "
        "note what is worth a human's attention: object ids in paths or params, "
        "redirect or URL parameters, reflected values, auth tokens in unusual "
        "places, admin or debug routes, verbose errors. Start with list_endpoints. "
        'Final shape: {"observations": [{"endpoint": "<endpoint key>", "note": '
        '"<what you saw>", "exchange_ids": ["<id>", ...]}]}. At most 15 observations.'
    ),
    tools=("list_endpoints", "get_endpoint", "get_exchanges"),
)

HYPOTHESIS = AgentSpec(
    name="hypothesis",
    instructions=(
        "Role: hypothesis writer. You get the analyst's observations. Turn the "
        "strongest into testable hypotheses mapped to a bug class (idor, ssrf, "
        "open-redirect, xss, sqli, auth, info-disclosure, other). Each must name a "
        "concrete next check the operator can run by hand. Use tools to confirm an "
        "endpoint detail when you need to. Confidence is low or medium only. "
        'Final shape: {"hypotheses": [{"title": "...", "bug_class": "...", '
        '"endpoint": "<endpoint key>", "rationale": "...", "next_check": "...", '
        '"confidence": "low|medium"}]}. At most 10 hypotheses.'
    ),
    tools=("get_endpoint", "get_exchanges", "list_signals"),
)

BUG_CLASSES = {"idor", "ssrf", "open-redirect", "xss", "sqli", "auth", "info-disclosure", "other"}
CONFIDENCE = {"low", "medium"}


@dataclass
class Checked:
    items: list[dict[str, Any]] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)


def _text(item: dict[str, Any], key: str, limit: int = 600) -> str | None:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:limit]


def check_observations(
    result: dict[str, Any], endpoints: set[str], exchange_ids: set[str]
) -> Checked:
    out = Checked()
    raw = result.get("observations")
    if not isinstance(raw, list):
        out.dropped.append("final answer has no observations list")
        return out
    for item in raw[:15]:
        if not isinstance(item, dict):
            out.dropped.append("observation is not an object")
            continue
        endpoint, note = _text(item, "endpoint"), _text(item, "note")
        if endpoint is None or note is None:
            out.dropped.append("observation without endpoint or note")
            continue
        if endpoint not in endpoints:
            out.dropped.append(f"unknown endpoint {endpoint!r}")
            continue
        ids = item.get("exchange_ids") or []
        cited = (
            [i for i in ids if isinstance(i, str) and i in exchange_ids]
            if isinstance(ids, list)
            else []
        )
        out.items.append({"endpoint": endpoint, "note": note, "exchange_ids": cited})
    return out


def check_hypotheses(result: dict[str, Any], endpoints: set[str]) -> Checked:
    out = Checked()
    raw = result.get("hypotheses")
    if not isinstance(raw, list):
        out.dropped.append("final answer has no hypotheses list")
        return out
    for item in raw[:10]:
        if not isinstance(item, dict):
            out.dropped.append("hypothesis is not an object")
            continue
        fields = {
            k: _text(item, k) for k in ("title", "bug_class", "endpoint", "rationale", "next_check")
        }
        missing = [k for k, v in fields.items() if v is None]
        if missing:
            out.dropped.append(f"hypothesis missing {', '.join(missing)}")
            continue
        if fields["endpoint"] not in endpoints:
            out.dropped.append(f"unknown endpoint {fields['endpoint']!r}")
            continue
        bug_class = str(fields["bug_class"]).lower()
        confidence = str(item.get("confidence", "low")).lower()
        out.items.append(
            {
                **fields,
                "bug_class": bug_class if bug_class in BUG_CLASSES else "other",
                # anything above medium needs stored evidence (G5), so cap it
                "confidence": confidence if confidence in CONFIDENCE else "low",
            }
        )
    return out
