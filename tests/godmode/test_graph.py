"""G6 attack graph: building, attack paths, host filter, exports, CLI."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.godmode.agents import run_investigation
from huntkit.godmode.evidence.model import BASELINE, CONFIRMED, TEST
from huntkit.godmode.evidence.store import create_plan, new_finding, record_verdict
from huntkit.godmode.graph import (
    attack_paths,
    build_graph,
    endpoint_key,
    playbook_for,
    render,
)
from huntkit.godmode.graph.export import MAX_LABEL, to_dot, to_mermaid
from huntkit.godmode.graph.model import (
    CAPTURED,
    ENDPOINT,
    EVIDENCE,
    FROM,
    HOST,
    PARAM,
    SHOWS,
    SIGNAL,
    SUGGESTS,
    TESTS,
    USES,
    Graph,
)
from huntkit.godmode.graph.paths import CONFIRMED as STAGE_CONFIRMED
from huntkit.godmode.graph.paths import EVIDENCED, LEAD, OPEN, SURFACE
from huntkit.intel.signals import VerifyState
from huntkit.utils import terminal as term
from huntkit.verify.engine import VerifyResult
from huntkit.verify.store import save_results

from .test_agents import Scripted
from .test_agents import _ws as _traffic_ws
from .test_drafts import _draft_scripts, _llm
from .test_evidence import BASE_XML, TEST_XML, _add
from .test_evidence import HOST as APP

runner = CliRunner()


def _recon(ws):
    ws.append_unique("recon/live.txt", [f"https://{APP}"])
    ws.append_unique(
        "urls/urls.txt", [f"https://{APP}/.git/config", f"https://{APP}/x?url=http://y"]
    )


def _full(tmp_path, *, evidence=True):
    """Recon, traffic, an investigation with a draft, and a finding using it."""
    ws = _traffic_ws(tmp_path)
    _recon(ws)
    inv = run_investigation(ws, _llm(ws, Scripted(_draft_scripts(ws))), drafts=True)
    finding = new_finding(
        ws, ws.gateway(), "operator", title="IDOR on orders", host=APP, drafts=inv.drafts
    )
    if evidence:
        _add(ws, finding.id, BASE_XML, BASELINE)
        _add(ws, finding.id, TEST_XML, TEST)
    return ws, inv, finding


def _path(graph, playbook):
    return next(p for p in attack_paths(graph) if p.playbook == playbook)


# --- building -------------------------------------------------------------------
def test_graph_links_every_source(tmp_path):
    ws, inv, finding = _full(tmp_path)
    graph = build_graph(ws)
    counts = graph.counts()
    assert counts[HOST] == 1 and counts[SIGNAL] == 2 and counts[ENDPOINT] == 2
    assert counts["hypothesis"] == 1 and counts["draft"] == 1 and counts["finding"] == 1
    assert counts[EVIDENCE] == 2 and counts[PARAM] > 0

    host = f"host:{APP}"
    assert graph.nodes[host].attrs["priority"]  # recon attributes merged into the host
    assert len(graph.outgoing(host, SHOWS)) == 2
    draft = f"draft:{inv.drafts[0]}"
    assert [e.rel for e in graph.outgoing(draft)] == [TESTS, FROM]
    assert graph.outgoing(f"finding:{finding.id}", USES)[0].dst == draft
    orders = graph.outgoing(draft, TESTS)[0].dst
    assert {e.src for e in graph.incoming(orders, CAPTURED)} == {
        n.id for n in graph.of_kind(EVIDENCE)
    }
    ssrf = [e.src for e in graph.incoming("playbook:ssrf", SUGGESTS)]
    assert ssrf and all(s.startswith("signal:") for s in ssrf)
    data = graph.to_dict()
    assert data["counts"] == counts and len(data["edges"]) == len(graph.edges)


def test_dead_signals_and_missing_links_are_left_out(tmp_path):
    ws = _traffic_ws(tmp_path)
    _recon(ws)
    save_results(ws, {(APP, "git-exposed"): VerifyResult(VerifyState.DEAD, "404")})
    finding = new_finding(
        ws, ws.gateway(), "operator", title="x", host="api.acme.com", drafts=["DR-0000000000"]
    )
    other = BASE_XML.replace(APP, "api.acme.com")
    _add(ws, finding.id, other, BASELINE)
    (ws.path("godmode", "investigations", "INV-x")).mkdir(parents=True)
    ws.path("godmode", "investigations", "INV-x", "result.json").write_text(
        json.dumps({"id": "INV-x", "hypotheses": [{"title": "t", "endpoint": "GET gone"}]}),
        "utf-8",
    )
    graph = build_graph(ws)
    assert graph.counts()[SIGNAL] == 1  # the dead .git signal is gone
    assert graph.counts()["hypothesis"] == 0  # its endpoint is not in the traffic
    fid = f"finding:{finding.id}"
    assert graph.outgoing(fid, USES) == []
    ev = graph.of_kind(EVIDENCE)[0]
    assert graph.outgoing(ev.id, CAPTURED) == []  # no traffic for that host


def test_endpoint_key_and_playbook_for():
    assert endpoint_key("get", "https://App.acme.com/api/users/77/orders?x=1") == (
        "GET https://app.acme.com/api/users/{int}/orders"
    )
    assert endpoint_key("POST", "http://a.acme.com:8080") == "POST http://a.acme.com:8080/"
    assert endpoint_key("GET", "https://a.acme.com:443/") == "GET https://a.acme.com/"
    assert endpoint_key("GET", "https://a.acme.com:99999/") == "GET https://a.acme.com/"
    assert playbook_for("auth") == "authn" and playbook_for(" IDOR ") == "idor"
    assert playbook_for("lfi") == "" and playbook_for("") == ""


def test_graph_model_merges_and_ignores_dangling_edges():
    graph = Graph("p")
    a = graph.add(HOST, "a", host="a")
    assert graph.add(HOST, "a", priority="High", empty="") == a
    assert graph.nodes[a].attrs == {"host": "a", "priority": "High"}
    b = graph.add(ENDPOINT, "GET x", host="a")
    graph.link(a, "exposes", b)
    graph.link(a, "exposes", b)
    graph.link(a, "exposes", "endpoint:missing")
    assert len(graph.edges) == 1


# --- attack paths -----------------------------------------------------------------
def test_paths_rank_by_stage(tmp_path):
    ws, _, finding = _full(tmp_path)
    paths = attack_paths(build_graph(ws))
    assert paths[0].playbook == "idor" and paths[0].stage == EVIDENCED
    idor = paths[0]
    assert idor.findings == [finding.id] and idor.hosts == [APP] and len(idor.drafts) == 1
    assert idor.endpoints and "verdict" in idor.next
    rest = paths[1:]
    assert all(p.stage == SURFACE for p in rest)
    assert rest[0].severity  # recon-backed paths come before traffic-only ones
    assert rest[0].to_dict()["next"].startswith("run")

    record_verdict(ws, ws.gateway(), "operator", finding.id, CONFIRMED, indicator="bob@acme.com")
    assert _path(build_graph(ws), "idor").stage == STAGE_CONFIRMED

    record_verdict(ws, ws.gateway(), "operator", finding.id, "refuted")
    refuted = _path(build_graph(ws), "idor")
    assert refuted.stage == LEAD and refuted.refuted == [finding.id] and refuted.findings == []


def test_paths_for_open_findings_and_plans(tmp_path):
    ws, _, finding = _full(tmp_path, evidence=False)
    assert _path(build_graph(ws), "idor").stage == OPEN
    bare = new_finding(ws, ws.gateway(), "operator", title="cors", host=APP)
    create_plan(ws, ws.gateway(), "operator", bare.id, playbook="cors")
    cors = _path(build_graph(ws), "cors")
    assert cors.stage == OPEN and cors.findings == [bare.id] and cors.severity == ""


def test_host_filter(tmp_path):
    ws, _, finding = _full(tmp_path)
    new_finding(ws, ws.gateway(), "operator", title="other", host="api.acme.com")
    graph = build_graph(ws)
    app_only = graph.subgraph(APP.upper())
    assert f"host:{APP}" in app_only.nodes and "host:api.acme.com" not in graph.subgraph(APP).nodes
    assert "playbook:idor" in app_only.nodes
    assert all(n.host in (APP, "") for n in app_only.nodes.values())
    assert all(e.src in app_only.nodes and e.dst in app_only.nodes for e in app_only.edges)
    assert list(graph.subgraph("api.acme.com").nodes) == [
        "finding:HK-0002",
        "host:api.acme.com",
    ]


# --- exports ----------------------------------------------------------------------
def _hostile() -> Graph:
    graph = Graph('p"x')
    a = graph.add(HOST, "a", 'evil"]; x -> y [label="\\', host="a")
    b = graph.add(PARAM, "p", "<script>`#`\nnext", host="a")
    graph.add(ENDPOINT, "e", "x" * 200, host="a")
    graph.link(a, "takes", b)
    return graph


def test_dot_escapes_labels():
    dot = to_dot(_hostile())
    assert dot.startswith('digraph "huntkit p\\"x" {')
    assert 'label="evil\\"]; x -> y [label=\\"\\\\"' in dot
    assert "\n  next" not in dot  # the newline in the label was flattened
    assert "x" * MAX_LABEL not in dot and "..." in dot
    assert '"host:a" -> "param:p" [label="takes"];' in dot


def test_mermaid_escapes_labels():
    text = to_mermaid(_hostile())
    assert text.startswith("flowchart LR\n")
    assert "<script>" not in text and "#lt;script#gt;#96;#35;#96; next" in text
    assert "evil#quot;]; x -#gt; y [label=#quot;\\" in text
    assert "  n1 -->|takes| n2" in text


def test_render_formats(tmp_path):
    ws, _, finding = _full(tmp_path)
    graph = build_graph(ws)
    assert json.loads(render(graph, "json"))["counts"]["finding"] == 1
    assert finding.id in render(graph, "dot") and finding.id in render(graph, "mermaid")
    with pytest.raises(ValueError, match="unknown format"):
        render(graph, "png")


# --- CLI ----------------------------------------------------------------------------
@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(term.console, "_width", 250)
    return tmp_path


def _cli(*args):
    return runner.invoke(app, ["godmode", "graph", *args])


def test_cli_summary_paths_node(home):
    ws, _, finding = _full(home)
    record_verdict(ws, ws.gateway(), "operator", finding.id, "refuted")
    summary = _cli("summary", "-p", "acme")
    assert summary.exit_code == 0 and "hypothesis" in summary.output
    filtered = _cli("summary", "-p", "acme", "--host", APP)
    assert filtered.exit_code == 0 and f"{APP})" in filtered.output

    paths = _cli("paths", "-p", "acme")
    assert paths.exit_code == 0 and "idor" in paths.output
    assert f"refuted, not counted: {finding.id}" in paths.output

    node = _cli("node", f"finding:{finding.id}", "-p", "acme")
    assert node.exit_code == 0 and "refuted" in node.output and "uses" in node.output
    missing = _cli("node", "HK-0001", "-p", "acme")
    assert missing.exit_code == 2 and f"finding:{finding.id}" in missing.output


def test_cli_export(home):
    ws, _, finding = _full(home)
    out = _cli("export", "-p", "acme")
    assert out.exit_code == 0 and json.loads(out.output)["program"] == "acme"
    target = home / "graph.dot"
    written = _cli("export", "-f", "dot", "-o", str(target), "-p", "acme", "--host", APP)
    assert written.exit_code == 0 and target.read_text("utf-8").startswith("digraph")
    assert _cli("export", "-f", "png", "-p", "acme").exit_code == 2


def test_cli_empty_and_errors(home):
    from huntkit.core.workspace import Workspace

    Workspace.open("empty", base=home)
    empty = _cli("summary", "-p", "empty")
    assert empty.exit_code == 0 and "empty: run recon" in empty.output
    assert _cli("paths", "-p", "empty").exit_code == 0
    Workspace.open("second", base=home)
    assert _cli("summary").exit_code == 2  # two workspaces, none picked


def test_graph_is_a_paid_feature(home, real_license):
    assert _cli("summary").exit_code != 0
