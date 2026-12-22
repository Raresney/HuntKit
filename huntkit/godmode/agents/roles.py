"""The agents and the checks applied to what they return.

Agent output is treated as a claim, not a fact: every endpoint key and exchange
id it cites must exist in the workspace, or the item is dropped. Hypotheses
can say Low or Medium confidence and nothing higher; raising confidence needs
stored evidence, which is G5 work, and an agent cannot do it. Repeater drafts
must start from a stored exchange and pass the draft rules in
``godmode/drafts/model.py``; a draft that breaks one is dropped with the reason.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from ..drafts.model import Draft, DraftError, build_draft
from ..traffic.model import Exchange
from ..traffic.templating import template_path
from .agent import AgentSpec

HTTP_ANALYST = AgentSpec(
    name="http-analyst",
    instructions=(
        "Role: HTTP analyst. You get the candidate leads HuntKit's rules flagged in "
        "the captured traffic, one JSON object per line: an endpoint key, the "
        "signals that fired and sample exchange ids. Rules over-match, so judge each "
        "lead: keep the ones worth a human's time (object ids a user could swap, URL "
        "or redirect parameters, file names, sensitive routes, state-changing calls "
        "on user objects) and leave out the noise (a page number is not an object "
        "id). In each note say what makes the lead worth testing. You may open up "
        "to three endpoints with the tools, or use list_endpoints to look for "
        "something the rules missed; with no candidate leads, start with "
        "list_endpoints. Response bodies are not stored. "
        'Final shape: {"observations": [{"endpoint": "<endpoint key>", "note": '
        '"<why it is worth testing>", "exchange_ids": ["<id>", ...]}]}, strongest '
        "first, at most 12 observations."
    ),
    tools=("list_endpoints", "get_endpoint", "get_exchanges"),
)

HYPOTHESIS = AgentSpec(
    name="hypothesis",
    instructions=(
        "Role: hypothesis writer. You get the analyst's observations and a summary "
        "of each endpoint they name (parameters, hints, status codes). Turn the "
        "strongest into testable hypotheses mapped to a bug class (idor, ssrf, "
        "open-redirect, xss, sqli, auth, info-disclosure, other). Changing an object "
        "id to reach another user's data is idor on any method, also when the id is "
        "in the body. Each hypothesis names a concrete next check the operator can "
        "run by hand. The endpoint summary has an authed flag, true only when a "
        "captured request to that endpoint carried a credential. Do not raise idor or "
        "auth hypotheses on an endpoint whose authed is false; with no session it is "
        "public, so there is no other user's data to reach. "
        "Confidence is low or medium only: medium when the endpoint "
        "summary shows the parameter the hypothesis depends on, low otherwise. "
        'Final shape: {"hypotheses": [{"title": "...", "bug_class": "...", '
        '"endpoint": "<endpoint key>", "rationale": "...", "next_check": "...", '
        '"confidence": "low|medium"}]}. At most 10 hypotheses.'
    ),
    tools=(),
)

REPEATER = AgentSpec(
    name="repeater",
    instructions=(
        "Role: Repeater drafter. You get hypotheses and one captured request per "
        "hypothesis endpoint. For the strongest hypotheses, propose one HTTP request "
        "each that the operator can send from Burp Repeater to test it. Every draft "
        "starts from one of those captured requests (base_exchange, its id) and "
        "lists only what to change: method, path, query (name -> "
        "value, null removes), headers (name -> value, null removes), body. path is "
        "the path alone with real values (/api/orders/77), never the full URL or a "
        "{placeholder}. Host, "
        "scheme and port always stay those of the base exchange. Credential headers "
        "(Authorization, Cookie, API keys) can be removed but never given a value. "
        "Prefer the smallest change that tests the hypothesis; avoid PUT, PATCH and "
        "DELETE unless the hypothesis needs them. "
        'Final shape: {"drafts": [{"hypothesis": "<hypothesis title>", '
        '"base_exchange": "<exchange id>", "title": "...", "rationale": "...", '
        '"expect": "<response that would support the hypothesis>", '
        '"changes": {"method": "...", "path": "...", "query": {}, "headers": {}, '
        '"body": "..."}}]}. At most 8 drafts.'
    ),
    tools=(),
)

PLANNER = AgentSpec(
    name="planner",
    instructions=(
        "Role: test planner. You get one finding, the Repeater drafts linked to it, "
        "and the index of the playbooks in HuntKit's knowledge base; read a "
        "playbook's numbered detection checklist with playbook_checks. "
        "Choose and order the manual checks that would confirm or refute the finding. "
        "Every step points at something that already exists: a linked draft (its id), "
        "a playbook checklist item (playbook id and check number, counting from 1), "
        "or the baseline. Do not write requests, payloads or new test techniques; "
        "for each step say in one sentence what response would support the finding "
        "(expect) and what would refute it (refute). Use the tools to look at the "
        "finding's endpoints when that helps you choose. "
        'Final shape: {"playbook": "<playbook id or empty>", "steps": [{"title": '
        '"...", "kind": "baseline|test|observation", "draft": "<draft id>", '
        '"playbook": "<playbook id>", "check": <number>, "expect": "...", '
        '"refute": "..."}]}. At most 12 steps.'
    ),
    tools=("playbook_checks", "list_endpoints", "get_endpoint", "get_exchanges"),
)

MAX_DRAFTS = 8
_METHOD_PREFIX = re.compile(r"^[A-Z]+\s+")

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


ACCESS_CONTROL = {"idor", "auth"}


def check_hypotheses(
    result: dict[str, Any], endpoints: set[str], authed: frozenset[str] = frozenset()
) -> Checked:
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
        # An access-control hypothesis needs a session to escalate against. On an
        # endpoint that never saw a credential there is none, so drop it as noise.
        if bug_class in ACCESS_CONTROL and fields["endpoint"] not in authed:
            out.dropped.append(
                f"{bug_class} on public endpoint {fields['endpoint']!r} (no credential seen)"
            )
            continue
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


def _plain_changes(changes: Any, base: Exchange) -> Any:
    """Undo the usual small-model slips in ``changes.path`` before the strict rules run.

    Models often copy the endpoint key or the full URL into ``path``. When that
    points at the base exchange's own origin, keep only the path and fold any
    query it carried into ``changes.query`` (unless the model already set one);
    when it is the endpoint template itself (``/users/{int}``), the path is not
    being changed. Anything else is left alone for ``build_draft`` to judge.
    """
    if not isinstance(changes, dict) or not isinstance(changes.get("path"), str):
        return changes
    path = _METHOD_PREFIX.sub("", changes["path"].strip())
    out = dict(changes)
    if "://" in path:
        parts = urllib.parse.urlsplit(path)
        if f"{parts.scheme}://{parts.netloc}" != base.origin:
            return changes
        if parts.query and "query" not in out:
            out["query"] = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        path = parts.path or "/"
    if path == template_path(urllib.parse.urlsplit(base.url).path or "/")[0]:
        del out["path"]
    else:
        out["path"] = path
    return out


def check_drafts(
    result: dict[str, Any],
    exchanges: dict[str, Exchange],
    *,
    investigation: str = "",
    created: str = "",
) -> tuple[list[Draft], list[str]]:
    """Build the drafts the repeater agent proposed; drop and explain the rest."""
    drafts: list[Draft] = []
    dropped: list[str] = []
    raw = result.get("drafts")
    if not isinstance(raw, list):
        return drafts, ["final answer has no drafts list"]
    for item in raw[:MAX_DRAFTS]:
        if not isinstance(item, dict):
            dropped.append("draft is not an object")
            continue
        base = exchanges.get(str(item.get("base_exchange", "")))
        if base is None:
            dropped.append(f"draft cites unknown exchange {item.get('base_exchange')!r}")
            continue
        title = _text(item, "title")
        if title is None:
            dropped.append("draft without a title")
            continue
        try:
            draft = build_draft(
                base,
                _plain_changes(item.get("changes"), base),
                title=title,
                rationale=str(item.get("rationale", "")),
                expect=str(item.get("expect", "")),
                hypothesis=str(item.get("hypothesis", "")),
                author=REPEATER.name,
                investigation=investigation,
                created=created,
            )
        except DraftError as exc:
            dropped.append(f"draft {title!r}: {exc}")
            continue
        drafts.append(draft)
    return drafts, dropped
