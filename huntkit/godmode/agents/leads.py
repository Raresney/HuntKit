"""Candidate leads: what HuntKit's own rules flag, handed to the analyst.

A small local model that has to find leads by browsing the inventory one
endpoint at a time misses obvious ones. The parameter hints and a few route
rules already find them without a model, so the analyst starts from this list
and its job becomes judging, ranking and explaining, not searching.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..traffic.intel import Endpoint, hints_for
from ..traffic.model import PATH, Exchange
from .context import endpoint_key

MAX_LEADS = 25
EXCHANGES_PER_LEAD = 2

# Bug classes in the order a hunter usually wants to look at them.
HINT_RANK = {
    "idor": 0,
    "ssrf": 1,
    "open-redirect": 2,
    "lfi": 3,
    "sqli": 4,
    "ssti": 5,
    "xss": 6,
}
ROUTE = re.compile(
    r"/(admin|internal|debug|actuator|config|settings|manage|staff|graphql|swagger|"
    r"api-docs|metrics|health|console)(/|$)",
    re.I,
)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Numbers that count or page things, not objects another user owns.
COUNTERS = re.compile(
    r"^(page|page_?size|per_?page|limit|offset|size|count|start|rating|stars|qty|"
    r"quantity|amount|total|price|version|v|year|month|day|ts|timestamp)$",
    re.I,
)
WEAK = 8  # rank of a lead that only a numeric value flagged


@dataclass
class Lead:
    endpoint: str
    signals: list[str] = field(default_factory=list)
    exchange_ids: list[str] = field(default_factory=list)
    rank: tuple[int, int, int, str] = (99, 1, 0, "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "signals": self.signals,
            "exchange_ids": self.exchange_ids,
        }


def _ids_by_endpoint(exchanges: Iterable[Exchange]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ex in sorted(exchanges, key=lambda e: e.id):
        ids = out.setdefault(endpoint_key(ex), [])
        if len(ids) < EXCHANGES_PER_LEAD:
            ids.append(ex.id)
    return out


def _lead(ep: Endpoint, ids: list[str]) -> Lead | None:
    signals: list[str] = []
    best = 99
    in_path = 1  # 0 when the strongest signal is an id in the path: /users/{int}
    for stat in sorted(ep.params.values(), key=lambda p: p.name):
        for rule in hints_for(stat):
            rank = HINT_RANK.get(rule.hint, 9)
            if rule.hint == "idor":
                if COUNTERS.match(stat.name):
                    continue
                if rule.value is not None and stat.locations != {PATH}:
                    rank = WEAK  # a number in a query or body, named like nothing
            where = "/".join(sorted(stat.locations))
            signals.append(f"{rule.hint}: {stat.name} ({where}) {rule.reason}")
            if rank < best or (rank == best and PATH in stat.locations):
                in_path = 0 if PATH in stat.locations else in_path
            best = min(best, rank)
    route = ROUTE.search(ep.template)
    if route:
        signals.append(f"route: /{route.group(1)} looks sensitive")
        best = min(best, 7)
    denied = sorted(s for s in ep.statuses if s in (401, 403))
    if denied:
        signals.append(f"access control: answered {', '.join(map(str, denied))}")
        best = min(best, 7)
    if not signals:
        return None
    if ep.method in WRITE_METHODS:
        signals.append(f"state-changing method {ep.method}")
    # an id in the path first, then more signals, then the key for a stable order
    return Lead(ep.key, signals, ids, (best, in_path, -len(signals), ep.key))


def uncovered_strong_leads(leads: Iterable[Lead], covered: set[str], limit: int = 3) -> list[Lead]:
    """The strongest leads a weak analyst must not be allowed to lose.

    An object id straight in the path (``/basket/{int}``) is the most reliable
    IDOR signal HuntKit has, and it needs no model judgement. When the analyst
    did not name such an endpoint, return it anyway (strongest first) so the
    hypothesis stage still sees it. ``rank`` is ``(bug class, id-in-path, ...)``,
    so ``rank[0] == 0`` is idor and ``rank[1] == 0`` is the id-in-path case.
    """
    strong = sorted(
        (ld for ld in leads if ld.rank[0] == 0 and ld.rank[1] == 0 and ld.endpoint not in covered),
        key=lambda ld: ld.rank,
    )
    return strong[:limit]


def candidate_leads(
    endpoints: Iterable[Endpoint], exchanges: Iterable[Exchange], limit: int = MAX_LEADS
) -> list[Lead]:
    ids = _ids_by_endpoint(exchanges)
    leads = [lead for ep in endpoints if (lead := _lead(ep, ids.get(ep.key, []))) is not None]
    # Round-robin over bug classes so the top of the list covers every class:
    # a model that keeps the first few leads should not see only IDOR.
    by_class: dict[int, list[Lead]] = {}
    for lead in sorted(leads, key=lambda lead: lead.rank):
        by_class.setdefault(lead.rank[0], []).append(lead)
    ordered = sorted(
        (lead for group in by_class.values() for lead in group),
        key=lambda lead: (by_class[lead.rank[0]].index(lead), lead.rank),
    )
    return ordered[:limit]
