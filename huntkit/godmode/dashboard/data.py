"""What the dashboard shows, as plain JSON-ready dicts.

Every function here reads the workspace and returns data; none writes,
sends, or calls a model. The server turns each into one GET route. Text in
these dicts comes from captured traffic, agents and the operator, so the
browser code puts all of it in the page as text, never as markup.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ...core.workspace import Workspace
from ..agents.orchestrator import list_investigations
from ..drafts.store import load_drafts
from ..evidence.model import FINDING_ID, ITEM_ID, EvidenceError
from ..evidence.store import (
    assess_finding,
    list_findings,
    load_plan,
    load_verdict,
    timeline,
)
from ..graph import attack_paths, build_graph
from ..graph.model import KINDS, Graph
from ..graph.paths import STAGES
from ..traffic.intel import hints_for
from ..traffic.store import load_endpoints

MAX_GRAPH_NODES = 400
MAX_BODY_CHARS = 64 * 1024

# graph layout: one column per kind, left to right
COLUMNS = {
    "host": 0,
    "signal": 1,
    "endpoint": 1,
    "param": 2,
    "hypothesis": 2,
    "draft": 3,
    "playbook": 4,
    "finding": 4,
    "evidence": 5,
}
COL_WIDTH = 260
ROW_HEIGHT = 34
MARGIN = 20


class NotFound(LookupError):
    """The id names nothing in this workspace."""


def _graph(ws: Workspace, host: str = "") -> Graph:
    graph = build_graph(ws)
    return graph.subgraph(host) if host else graph


def overview(ws: Workspace) -> dict[str, Any]:
    graph = build_graph(ws)
    paths = attack_paths(graph)
    findings = [assess_finding(ws, f.id)[2] for f in list_findings(ws)]
    drafts = load_drafts(ws)
    return {
        "program": ws.program,
        "scope": list(ws.scope_in),
        "nodes": graph.counts(),
        "edges": len(graph.edges),
        "stages": {s: sum(1 for p in paths if p.stage == s) for s in STAGES},
        "findings": {
            "total": len(findings),
            "status": dict(Counter(a.status for a in findings)),
            "confidence": dict(Counter(a.confidence.label for a in findings)),
        },
        "drafts": dict(Counter(d.status for d in drafts)),
        "investigations": len(list_investigations(ws)),
        "hosts": sorted({n.host for n in graph.of_kind("host")}),
        "top_paths": [p.to_dict() for p in paths[:5]],
    }


def paths(ws: Workspace, host: str = "") -> list[dict[str, Any]]:
    return [p.to_dict() for p in attack_paths(_graph(ws, host))]


def findings(ws: Workspace) -> list[dict[str, Any]]:
    out = []
    for finding in list_findings(ws):
        _, evidence, result = assess_finding(ws, finding.id)
        plan = load_plan(ws, finding.id)
        done, total = plan.progress if plan else (0, 0)
        out.append(
            {
                "id": finding.id,
                "title": finding.title,
                "host": finding.host,
                "severity": finding.severity,
                "confidence": result.confidence.label,
                "status": result.status,
                "tampered": bool(result.tampered),
                "evidence": len(evidence),
                "plan": {"finished": done, "total": total} if plan else None,
            }
        )
    return out


def finding(ws: Workspace, finding_id: str) -> dict[str, Any]:
    if not FINDING_ID.match(finding_id):
        raise NotFound(finding_id)
    try:
        record, evidence, result = assess_finding(ws, finding_id)
    except EvidenceError as exc:
        raise NotFound(finding_id) from exc
    plan = load_plan(ws, finding_id)
    verdict = load_verdict(ws, finding_id)
    return {
        "finding": record.to_dict(),
        "assessment": {
            "confidence": result.confidence.label,
            "status": result.status,
            "reasons": result.reasons,
            "tampered": result.tampered,
        },
        "verdict": verdict.to_dict() if verdict else None,
        "evidence": [{**ev.item.to_dict(), "intact": ev.intact} for ev in evidence],
        "plan": None
        if plan is None
        else {
            "author": plan.author,
            "playbook": plan.playbook,
            "progress": list(plan.progress),
            "steps": [{**s.to_dict(), "guidance": s.guidance} for s in plan.steps],
        },
        "timeline": timeline(ws, record),
    }


def evidence_item(ws: Workspace, finding_id: str, item_id: str) -> dict[str, Any]:
    if not FINDING_ID.match(finding_id) or not ITEM_ID.match(item_id):
        raise NotFound(item_id)
    try:
        _, evidence, _ = assess_finding(ws, finding_id)
    except EvidenceError as exc:
        raise NotFound(finding_id) from exc
    for ev in evidence:
        if ev.item.id == item_id:
            return {
                "item": {**ev.item.to_dict(), "intact": ev.intact},
                "request": ev.request.decode("utf-8", "replace")[:MAX_BODY_CHARS],
                "response": ev.response_text[:MAX_BODY_CHARS],
            }
    raise NotFound(item_id)


def endpoints(ws: Workspace) -> list[dict[str, Any]]:
    out = []
    for ep in load_endpoints(ws):
        out.append(
            {
                "key": ep.key,
                "hits": ep.hits,
                "statuses": sorted(ep.statuses),
                "params": [
                    {
                        "name": name,
                        "locations": sorted(stat.locations),
                        "hints": [r.hint for r in hints_for(stat)],
                    }
                    for name, stat in sorted(ep.params.items())
                ],
            }
        )
    return out


def drafts(ws: Workspace) -> list[dict[str, Any]]:
    return [
        {
            "id": d.id,
            "title": d.title,
            "status": d.status,
            "method": d.method,
            "url": d.url,
            "expect": d.expect,
            "hypothesis": d.hypothesis,
            "author": d.author,
            "unsafe": d.unsafe,
        }
        for d in load_drafts(ws)
    ]


def investigations(ws: Workspace) -> list[dict[str, Any]]:
    return [
        {
            "id": inv["id"],
            "status": inv.get("status", ""),
            "model": f"{inv.get('provider', '')}/{inv.get('model', '')}",
            "error": inv.get("error", ""),
            "hypotheses": inv.get("hypotheses", []),
            "drafts": inv.get("drafts", []),
            "dropped": len(inv.get("dropped", [])),
        }
        for inv in reversed(list_investigations(ws))
    ]


def layout(graph: Graph) -> dict[str, Any]:
    """Place nodes in columns by kind; the browser only draws."""
    columns: dict[int, list[str]] = {}
    for nid in sorted(graph.nodes, key=lambda n: (graph.nodes[n].kind, n)):
        columns.setdefault(COLUMNS[graph.nodes[nid].kind], []).append(nid)
    nodes = []
    for col, ids in sorted(columns.items()):
        for row, nid in enumerate(ids):
            node = graph.nodes[nid]
            nodes.append(
                {
                    **node.to_dict(),
                    "x": MARGIN + col * COL_WIDTH,
                    "y": MARGIN + row * ROW_HEIGHT,
                }
            )
    rows = max((len(ids) for ids in columns.values()), default=0)
    return {
        "width": MARGIN * 2 + (max(COLUMNS.values()) + 1) * COL_WIDTH,
        "height": MARGIN * 2 + rows * ROW_HEIGHT,
        "nodes": nodes,
        "edges": [e.to_dict() for e in graph.edges],
    }


def graph(ws: Workspace, host: str = "") -> dict[str, Any]:
    full = _graph(ws, host)
    out: dict[str, Any] = {
        "program": ws.program,
        "host": host,
        "counts": full.counts(),
        "kinds": list(KINDS),
        "truncated": len(full.nodes) > MAX_GRAPH_NODES,
    }
    if out["truncated"]:
        out.update(width=0, height=0, nodes=[], edges=[])
    else:
        out.update(layout(full))
    return out


def node(ws: Workspace, node_id: str) -> dict[str, Any]:
    full = build_graph(ws)
    found = full.nodes.get(node_id)
    if found is None:
        raise NotFound(node_id)
    return {
        **found.to_dict(),
        "out": [e.to_dict() for e in full.outgoing(node_id)],
        "in": [e.to_dict() for e in full.incoming(node_id)],
    }
