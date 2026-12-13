"""Attack paths over the graph: one per playbook, ranked by how far it got.

``IntelReport.attack_paths()`` in the public core groups recon signals by
playbook. Here the same grouping takes in everything else the workspace knows
about that bug class: parameters whose hints point at it, agent hypotheses,
the drafts that test them, and findings whose plan follows it or that use those
drafts. Each path gets a stage:

- surface: only recon signals or parameter hints point here
- lead: a hypothesis or a draft exists
- finding: an open finding, Low confidence
- evidence: an open finding at Medium or High confidence
- confirmed: a finding the operator confirmed with an indicator

Refuted findings are listed but never raise a stage. The ``next`` line is
operator workflow (which HuntKit command moves the path along), not test
content.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ...utils.severity import Severity
from ..evidence.confidence import Confidence
from .model import (
    DRAFT,
    ENDPOINT,
    FOLLOWS,
    FROM,
    HYPOTHESIS,
    PARAM,
    PLAYBOOK,
    SIGNAL,
    SUGGESTS,
    TAKES,
    TARGETS,
    TESTS,
    USES,
    Graph,
)

SURFACE = "surface"
LEAD = "lead"
OPEN = "finding"
EVIDENCED = "evidence"
CONFIRMED = "confirmed"
STAGES = (SURFACE, LEAD, OPEN, EVIDENCED, CONFIRMED)

NEXT = {
    SURFACE: "run `godmode agents run --drafts` or open a finding by hand",
    LEAD: "review the drafts, then `godmode evidence new --draft <id>`",
    OPEN: "capture a baseline and a test response with `godmode evidence add`",
    EVIDENCED: "record a verdict with an indicator: `godmode evidence verdict`",
    CONFIRMED: "write it up: `godmode evidence show` and `timeline`",
}


@dataclass
class AttackPath:
    playbook: str
    title: str
    stage: str
    severity: str = ""  # worst live recon signal, "" when only traffic points here
    hosts: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    signals: int = 0
    params: int = 0
    hypotheses: list[str] = field(default_factory=list)
    drafts: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    refuted: list[str] = field(default_factory=list)

    @property
    def next(self) -> str:
        return NEXT[self.stage]

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        data["next"] = self.next
        return data


def _key(nid: str) -> str:
    return nid.split(":", 1)[1]


def _path(graph: Graph, pid: str) -> AttackPath:
    node = graph.nodes[pid]
    sources = [graph.nodes[e.src] for e in graph.incoming(pid, SUGGESTS)]
    signals = [n for n in sources if n.kind == SIGNAL]
    params = [n for n in sources if n.kind == PARAM]
    hyps = [n for n in sources if n.kind == HYPOTHESIS]

    endpoints: set[str] = set()
    for param in params:
        endpoints |= {e.src for e in graph.incoming(param.id, TAKES)}
    for hyp in hyps:
        endpoints |= {e.dst for e in graph.outgoing(hyp.id, TARGETS)}

    drafts = {e.src for h in hyps for e in graph.incoming(h.id, FROM)}
    findings = {e.src for e in graph.incoming(pid, FOLLOWS)}
    findings |= {e.src for d in drafts for e in graph.incoming(d, USES)}
    drafts |= {e.dst for f in findings for e in graph.outgoing(f, USES) if e.dst in graph.nodes}
    for draft in drafts:
        endpoints |= {e.dst for e in graph.outgoing(draft, TESTS)}

    live = [graph.nodes[f] for f in sorted(findings) if graph.nodes[f].attrs["status"] != "refuted"]
    refuted = sorted(f for f in findings if f not in {n.id for n in live})
    if any(n.attrs["status"] == "confirmed" for n in live):
        stage = CONFIRMED
    elif any(int(n.attrs["rank"]) >= int(Confidence.MEDIUM) for n in live):
        stage = EVIDENCED
    elif live:
        stage = OPEN
    elif hyps or drafts:
        stage = LEAD
    else:
        stage = SURFACE

    hosts = {n.host for n in signals + params + hyps}
    hosts |= {graph.nodes[i].host for i in endpoints | drafts | findings}
    worst = max((int(n.attrs["rank"]) for n in signals), default=0)
    return AttackPath(
        playbook=_key(pid),
        title=node.label,
        stage=stage,
        severity=Severity(worst).label if worst else "",
        hosts=sorted(h for h in hosts if h),
        endpoints=sorted(_key(e) for e in endpoints if graph.nodes[e].kind == ENDPOINT),
        signals=len(signals),
        params=len(params),
        hypotheses=sorted(_key(h.id) for h in hyps),
        drafts=sorted(_key(d) for d in drafts if graph.nodes[d].kind == DRAFT),
        findings=sorted(_key(n.id) for n in live),
        refuted=[_key(f) for f in refuted],
    )


def attack_paths(graph: Graph) -> list[AttackPath]:
    """Every playbook something points at, furthest along first."""
    paths = [_path(graph, n.id) for n in graph.of_kind(PLAYBOOK)]
    rank = {s: i for i, s in enumerate(STAGES)}
    severity = {s.label: int(s) for s in Severity}
    paths.sort(
        key=lambda p: (
            -rank[p.stage],
            -severity.get(p.severity, 0),
            -len(p.endpoints),
            -len(p.hosts),
            p.playbook,
        )
    )
    return paths
