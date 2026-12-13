"""Build the attack graph from what the workspace already holds.

Sources, each optional:

- recon intel (``huntkit analyze``): hosts and their live signals, and the
  playbooks each signal suggests
- imported traffic: endpoints, their parameters, and the bug-class hints the
  parameter rules give
- agent investigations: hypotheses and the endpoints they target
- Repeater drafts: the endpoint each one starts from and the hypothesis it tests
- findings: their host, drafts, plan playbooks, evidence and confidence

The graph is derived on every read and never stored, so it cannot drift from
its sources. Building it reads files only: nothing is sent and nothing is
written.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ...core.workspace import Workspace
from ...intel import analyze
from ...intel.signals import VerifyState
from ...knowledge.playbooks import get_playbook
from ..agents.orchestrator import list_investigations
from ..drafts.store import load_drafts
from ..evidence.store import assess_finding, list_findings, load_plan
from ..traffic.intel import hints_for
from ..traffic.store import load_endpoints, load_exchanges
from ..traffic.templating import template_path
from .model import (
    CAPTURED,
    DRAFT,
    ENDPOINT,
    EVIDENCE,
    EXPOSES,
    FINDING,
    FOLLOWS,
    FROM,
    HOST,
    HYPOTHESIS,
    ON,
    PARAM,
    PLAYBOOK,
    SHOWS,
    SIGNAL,
    SUGGESTS,
    SUPPORTS,
    TAKES,
    TARGETS,
    TESTS,
    USES,
    Graph,
    node_id,
)

# bug-class names used elsewhere that map to a playbook with another id
ALIASES = {"auth": "authn"}


def playbook_for(bug_class: str) -> str:
    """The playbook id for a bug class or hint, or "" when there is none."""
    name = ALIASES.get(bug_class.strip().lower(), bug_class.strip().lower())
    return name if name and get_playbook(name) is not None else ""


def endpoint_key(method: str, url: str) -> str:
    """The traffic endpoint key a captured request falls under."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    default = 443 if scheme == "https" else 80
    shown = "" if port in (None, default) else f":{port}"
    return f"{method.upper()} {scheme}://{host}{shown}{template_path(parts.path or '/')[0]}"


def _playbook(graph: Graph, bug_class: str) -> str:
    pid = playbook_for(bug_class)
    book = get_playbook(pid)
    if not pid or book is None:
        return ""
    return graph.add(PLAYBOOK, pid, book.title, severity=book.severity.label)


def _host(graph: Graph, host: str, **attrs: Any) -> str:
    return graph.add(HOST, host, host, host=host, **attrs)


def _recon(graph: Graph, ws: Workspace) -> None:
    report = analyze(ws)
    for intel in report.hosts:
        hid = _host(graph, intel.host, priority=intel.priority.label, score=intel.score)
        for sig in intel.signals:
            if sig.state is VerifyState.DEAD:
                continue
            sid = graph.add(
                SIGNAL,
                f"{intel.host}/{sig.id}",
                sig.title,
                host=intel.host,
                severity=sig.severity.label,
                rank=int(sig.severity),
                state=sig.state.label,
                category=sig.category,
            )
            graph.link(hid, SHOWS, sid)
            for pb in sig.playbooks:
                pid = _playbook(graph, pb)
                if pid:
                    graph.link(sid, SUGGESTS, pid)


def _traffic(graph: Graph, ws: Workspace) -> dict[str, str]:
    """Endpoints and params; returns exchange id -> endpoint node id."""
    for ep in load_endpoints(ws):
        host = (urlsplit(ep.origin).hostname or "").lower()
        hid = _host(graph, host)
        eid = graph.add(
            ENDPOINT,
            ep.key,
            ep.key,
            host=host,
            hits=ep.hits,
            statuses=sorted(ep.statuses),
        )
        graph.link(hid, EXPOSES, eid)
        for name in sorted(ep.params):
            stat = ep.params[name]
            hints = [rule.hint for rule in hints_for(stat)]
            pid = graph.add(
                PARAM,
                f"{ep.key}?{name}",
                name,
                host=host,
                locations=sorted(stat.locations),
                hints=hints,
            )
            graph.link(eid, TAKES, pid)
            for hint in hints:
                book = _playbook(graph, hint)
                if book:
                    graph.link(pid, SUGGESTS, book)
    by_exchange: dict[str, str] = {}
    for ex in load_exchanges(ws):
        eid = node_id(ENDPOINT, f"{ex.method} {ex.origin}{template_path(ex.path)[0]}")
        if eid in graph.nodes:
            by_exchange[ex.id] = eid
    return by_exchange


def _hypotheses(graph: Graph, ws: Workspace) -> dict[tuple[str, str], str]:
    """Hypothesis nodes; returns (investigation, title) -> node id."""
    out: dict[tuple[str, str], str] = {}
    for inv in list_investigations(ws):
        for n, hyp in enumerate(inv.get("hypotheses", []), start=1):
            endpoint = graph.nodes.get(node_id(ENDPOINT, str(hyp.get("endpoint", ""))))
            if endpoint is None:
                continue  # the traffic it cited is gone
            hid = graph.add(
                HYPOTHESIS,
                f"{inv['id']}#{n}",
                str(hyp.get("title", "")),
                host=endpoint.host,
                bug_class=hyp.get("bug_class", ""),
                confidence=hyp.get("confidence", ""),
            )
            graph.link(hid, TARGETS, endpoint.id)
            book = _playbook(graph, str(hyp.get("bug_class", "")))
            if book:
                graph.link(hid, SUGGESTS, book)
            out[(str(inv["id"]), str(hyp.get("title", "")))] = hid
    return out


def _drafts(
    graph: Graph,
    ws: Workspace,
    by_exchange: dict[str, str],
    hypotheses: dict[tuple[str, str], str],
) -> None:
    for draft in load_drafts(ws):
        did = graph.add(
            DRAFT, draft.id, draft.title, host=draft.host, status=draft.status, method=draft.method
        )
        endpoint = by_exchange.get(draft.base_exchange)
        if endpoint:
            graph.link(did, TESTS, endpoint)
        hyp = hypotheses.get((draft.investigation, draft.hypothesis))
        if hyp:
            graph.link(did, FROM, hyp)


def _findings(graph: Graph, ws: Workspace) -> None:
    for finding in list_findings(ws):
        _, evidence, result = assess_finding(ws, finding.id)
        hid = _host(graph, finding.host)
        fid = graph.add(
            FINDING,
            finding.id,
            finding.title,
            host=finding.host,
            severity=finding.severity,
            confidence=result.confidence.label,
            rank=int(result.confidence),
            status=result.status,
            tampered=bool(result.tampered),
        )
        graph.link(fid, ON, hid)
        for draft in finding.drafts:
            graph.link(fid, USES, node_id(DRAFT, draft))
        plan = load_plan(ws, finding.id)
        if plan is not None:
            books = [plan.playbook] + [s.playbook for s in plan.steps]
            for pb in dict.fromkeys(b for b in books if b):
                book = _playbook(graph, pb)
                if book:
                    graph.link(fid, FOLLOWS, book)
        for ev in evidence:
            item = ev.item
            vid = graph.add(
                EVIDENCE,
                item.id,
                f"{item.kind} {item.method} {item.status or ''}".strip(),
                host=finding.host,
                kind=item.kind,
                status=item.status,
                intact=ev.intact,
            )
            graph.link(vid, SUPPORTS, fid)
            graph.link(vid, CAPTURED, node_id(ENDPOINT, endpoint_key(item.method, item.url)))


def build_graph(ws: Workspace) -> Graph:
    graph = Graph(ws.program)
    _recon(graph, ws)
    by_exchange = _traffic(graph, ws)
    hypotheses = _hypotheses(graph, ws)
    _drafts(graph, ws, by_exchange, hypotheses)
    _findings(graph, ws)
    return graph
