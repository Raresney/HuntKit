"""Write the graph as JSON, Graphviz DOT or a Mermaid flowchart.

Labels come from captured traffic (paths, parameter names) and agent output,
so they are text the target or a model wrote. Each format escapes them: no
label can close its quotes, start a new statement, or carry markup into a
renderer.
"""

from __future__ import annotations

import json
import re

from .model import (
    DRAFT,
    ENDPOINT,
    EVIDENCE,
    FINDING,
    HOST,
    HYPOTHESIS,
    PARAM,
    PLAYBOOK,
    SIGNAL,
    Graph,
    Node,
)

FORMATS = ("json", "dot", "mermaid")
MAX_LABEL = 80

_SHAPES = {
    HOST: "box3d",
    SIGNAL: "note",
    PLAYBOOK: "hexagon",
    ENDPOINT: "box",
    PARAM: "ellipse",
    HYPOTHESIS: "parallelogram",
    DRAFT: "component",
    FINDING: "doubleoctagon",
    EVIDENCE: "folder",
}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _label(node: Node) -> str:
    text = _CONTROL.sub(" ", node.label)
    if node.kind == FINDING:
        text = f"{node.id.split(':', 1)[1]} {text} [{node.attrs.get('confidence', '')}]"
    elif node.kind == PLAYBOOK:
        text = f"playbook: {text}"
    text = " ".join(text.split())
    return text if len(text) <= MAX_LABEL else text[: MAX_LABEL - 3] + "..."


def to_json(graph: Graph) -> str:
    return json.dumps(graph.to_dict(), indent=2, sort_keys=True) + "\n"


def _dot_str(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_dot(graph: Graph) -> str:
    lines = [f"digraph {_dot_str('huntkit ' + graph.program)} {{", "  rankdir=LR;"]
    for nid in sorted(graph.nodes):
        node = graph.nodes[nid]
        lines.append(
            f"  {_dot_str(nid)} [label={_dot_str(_label(node))}, shape={_SHAPES[node.kind]}];"
        )
    for edge in graph.edges:
        lines.append(
            f"  {_dot_str(edge.src)} -> {_dot_str(edge.dst)} [label={_dot_str(edge.rel)}];"
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


_MERMAID_ESCAPES = {'"': "#quot;", "<": "#lt;", ">": "#gt;", "`": "#96;", "#": "#35;"}


def _mermaid_str(text: str) -> str:
    return '"' + "".join(_MERMAID_ESCAPES.get(c, c) for c in text) + '"'


def to_mermaid(graph: Graph) -> str:
    ids = {nid: f"n{i}" for i, nid in enumerate(sorted(graph.nodes))}
    lines = ["flowchart LR"]
    for nid, short in ids.items():
        node = graph.nodes[nid]
        lines.append(f"  {short}[{_mermaid_str(_label(node))}]")
    for edge in graph.edges:
        lines.append(f"  {ids[edge.src]} -->|{edge.rel}| {ids[edge.dst]}")
    return "\n".join(lines) + "\n"


def render(graph: Graph, fmt: str) -> str:
    if fmt == "json":
        return to_json(graph)
    if fmt == "dot":
        return to_dot(graph)
    if fmt == "mermaid":
        return to_mermaid(graph)
    raise ValueError(f"unknown format {fmt!r} (choose: {', '.join(FORMATS)})")
