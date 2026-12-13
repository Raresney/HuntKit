"""The attack graph: typed nodes and labelled edges.

Node ids carry their kind as a prefix (``host:app.acme.com``,
``endpoint:GET https://app.acme.com/api/users/{int}``) so they stay readable
in the CLI and in exports. Every node except a playbook has a ``host``
attribute, which is what ``subgraph(host)`` filters on.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

HOST = "host"
SIGNAL = "signal"
PLAYBOOK = "playbook"
ENDPOINT = "endpoint"
PARAM = "param"
HYPOTHESIS = "hypothesis"
DRAFT = "draft"
FINDING = "finding"
EVIDENCE = "evidence"
KINDS = (HOST, SIGNAL, PLAYBOOK, ENDPOINT, PARAM, HYPOTHESIS, DRAFT, FINDING, EVIDENCE)

# edge labels, read as "<src> <rel> <dst>"
EXPOSES = "exposes"  # host -> endpoint
TAKES = "takes"  # endpoint -> param
SHOWS = "shows"  # host -> signal
SUGGESTS = "suggests"  # signal | param | hypothesis -> playbook
TARGETS = "targets"  # hypothesis -> endpoint
TESTS = "tests"  # draft -> endpoint
FROM = "from"  # draft -> hypothesis
ON = "on"  # finding -> host
USES = "uses"  # finding -> draft
FOLLOWS = "follows"  # finding -> playbook (its plan)
SUPPORTS = "supports"  # evidence -> finding
CAPTURED = "captured"  # evidence -> endpoint


def node_id(kind: str, key: str) -> str:
    return f"{kind}:{key}"


@dataclass
class Node:
    id: str
    kind: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def host(self) -> str:
        return str(self.attrs.get("host", ""))

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "label": self.label, "attrs": self.attrs}


@dataclass(frozen=True)
class Edge:
    src: str
    rel: str
    dst: str

    def to_dict(self) -> dict[str, str]:
        return {"src": self.src, "rel": self.rel, "dst": self.dst}


@dataclass
class Graph:
    program: str
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    _edge_set: set[Edge] = field(default_factory=set, repr=False)

    def add(self, kind: str, key: str, label: str = "", /, **attrs: Any) -> str:
        """Add a node, or merge attributes into the one already there."""
        nid = node_id(kind, key)
        node = self.nodes.get(nid)
        if node is None:
            self.nodes[nid] = Node(nid, kind, label or key, dict(attrs))
        else:
            node.attrs.update({k: v for k, v in attrs.items() if v not in (None, "")})
        return nid

    def link(self, src: str, rel: str, dst: str) -> None:
        edge = Edge(src, rel, dst)
        if src in self.nodes and dst in self.nodes and edge not in self._edge_set:
            self._edge_set.add(edge)
            self.edges.append(edge)

    def of_kind(self, kind: str) -> list[Node]:
        return sorted((n for n in self.nodes.values() if n.kind == kind), key=lambda n: n.id)

    def outgoing(self, nid: str, rel: str | None = None) -> list[Edge]:
        return [e for e in self.edges if e.src == nid and (rel is None or e.rel == rel)]

    def incoming(self, nid: str, rel: str | None = None) -> list[Edge]:
        return [e for e in self.edges if e.dst == nid and (rel is None or e.rel == rel)]

    def counts(self) -> dict[str, int]:
        return {k: sum(1 for n in self.nodes.values() if n.kind == k) for k in KINDS}

    def subgraph(self, host: str) -> Graph:
        """The nodes about one host, plus the playbooks they point at."""
        host = host.strip().lower()
        keep = {nid for nid, n in self.nodes.items() if n.host == host}
        keep |= {e.dst for e in self.edges if e.src in keep and e.dst.startswith(PLAYBOOK + ":")}
        return self._only(keep)

    def _only(self, keep: Iterable[str]) -> Graph:
        wanted = set(keep)
        out = Graph(self.program)
        for nid in sorted(wanted):
            node = self.nodes[nid]
            out.nodes[nid] = Node(node.id, node.kind, node.label, dict(node.attrs))
        for edge in self.edges:
            out.link(edge.src, edge.rel, edge.dst)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "counts": self.counts(),
            "nodes": [self.nodes[k].to_dict() for k in sorted(self.nodes)],
            "edges": [e.to_dict() for e in self.edges],
        }
