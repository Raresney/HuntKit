"""G7 dashboard: the data routes, the server's guards, static files, CLI."""

from __future__ import annotations

import http.client
import json
import threading

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.core.workspace import Workspace
from huntkit.godmode.dashboard import data
from huntkit.godmode.dashboard.server import (
    COOKIE,
    CSP,
    ROUTES,
    DashboardError,
    DashboardServer,
)
from huntkit.godmode.evidence.store import create_plan, record_verdict

from .test_evidence import HOST as APP
from .test_graph import (
    _full,
    home,  # noqa: F401
)

runner = CliRunner()
TOKEN = "test-dashboard-token-0123456789"


# --- data -------------------------------------------------------------------------
def test_overview_and_lists(tmp_path):
    ws, inv, finding = _full(tmp_path)
    create_plan(ws, ws.gateway(), "operator", finding.id, playbook="idor")
    o = data.overview(ws)
    assert o["program"] == "acme" and o["hosts"] == [APP] and o["scope"] == ["*.acme.com"]
    assert o["stages"]["evidence"] == 1 and o["findings"]["total"] == 1
    assert o["findings"]["confidence"] == {"High": 1} and o["investigations"] == 1
    assert o["drafts"] == {"proposed": 1} and o["top_paths"][0]["playbook"] == "idor"

    assert [p["playbook"] for p in data.paths(ws, APP)][0] == "idor"
    assert data.paths(ws, "nobody.acme.com") == []
    listed = data.findings(ws)
    assert listed[0]["id"] == finding.id and listed[0]["evidence"] == 2
    assert listed[0]["plan"]["total"] > 0 and listed[0]["status"] == "open"
    assert any(p["hints"] for e in data.endpoints(ws) for p in e["params"])
    assert data.drafts(ws)[0]["id"] == inv.drafts[0]
    assert data.investigations(ws)[0]["hypotheses"][0]["bug_class"] == "idor"


def test_finding_detail_and_evidence(tmp_path):
    ws, _, finding = _full(tmp_path)
    record_verdict(ws, ws.gateway(), "operator", finding.id, "confirmed", indicator="bob@acme.com")
    d = data.finding(ws, finding.id)
    assert d["assessment"]["status"] == "confirmed" and d["verdict"]["indicator"] == "bob@acme.com"
    assert d["plan"] is None and len(d["evidence"]) == 2 and d["timeline"]
    assert all(e["intact"] for e in d["evidence"])

    item = d["evidence"][0]["id"]
    ev = data.evidence_item(ws, finding.id, item)
    assert ev["item"]["id"] == item and "HTTP/1.1" in ev["request"]
    assert "s3cr3t-session" not in ev["request"]  # stored redacted

    create_plan(ws, ws.gateway(), "operator", finding.id)
    assert data.finding(ws, finding.id)["plan"]["steps"][0]["guidance"]

    for bad in ("../x", "HK-9999"):
        with pytest.raises(data.NotFound):
            data.finding(ws, bad)
    for fid, iid in (
        ("HK-0001", "EV-0000000000"),
        ("HK-9999", item),
        ("x", item),
        ("HK-0001", "x"),
    ):
        with pytest.raises(data.NotFound):
            data.evidence_item(ws, fid, iid)


def test_graph_layout_node_and_truncation(tmp_path, monkeypatch):
    ws, _, finding = _full(tmp_path)
    g = data.graph(ws)
    assert not g["truncated"] and g["width"] > 0 and g["height"] > 0
    xs = {n["kind"]: n["x"] for n in g["nodes"]}
    assert xs["host"] < xs["endpoint"] < xs["param"] < xs["draft"] < xs["finding"] < xs["evidence"]
    assert len(g["edges"]) == len(data.build_graph(ws).edges)
    assert data.graph(ws, APP)["host"] == APP

    n = data.node(ws, f"finding:{finding.id}")
    assert n["kind"] == "finding" and n["out"] and n["in"]
    with pytest.raises(data.NotFound):
        data.node(ws, "host:nobody")

    monkeypatch.setattr(data, "MAX_GRAPH_NODES", 3)
    big = data.graph(ws)
    assert big["truncated"] and big["nodes"] == [] and big["counts"]["host"] == 1
    assert data.layout(data.Graph("p"))["height"] == data.MARGIN * 2


# --- server ------------------------------------------------------------------------
@pytest.fixture
def server(tmp_path):
    ws, _, finding = _full(tmp_path)
    srv = DashboardServer(ws, token=TOKEN, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _req(srv, path, *, method="GET", cookie=True, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    sent = {"Host": f"127.0.0.1:{srv.port}"}
    if cookie:
        sent["Cookie"] = f"{COOKIE}={TOKEN}"
    sent.update(headers or {})
    conn.request(method, path, body=body, headers=sent)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp, body


def test_server_refuses_bad_settings(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    with pytest.raises(DashboardError, match="loopback"):
        DashboardServer(ws, token=TOKEN, host="0.0.0.0", port=0)  # noqa: S104 - the refusal is the test
    with pytest.raises(DashboardError, match="must be an IP"):
        DashboardServer(ws, token=TOKEN, host="localhost", port=0)
    with pytest.raises(DashboardError, match="too short"):
        DashboardServer(ws, token="short", port=0)


def test_login_sets_a_strict_cookie(server):
    resp, _ = _req(server, "/", cookie=False)
    assert resp.status == 401
    resp, _ = _req(server, "/api/overview", cookie=False)
    assert resp.status == 401
    resp, _ = _req(server, "/?t=wrong", cookie=False)
    assert resp.status == 401
    resp, _ = _req(server, f"/?t={TOKEN}", cookie=False)
    assert resp.status == 303 and resp.getheader("Location") == "/"
    cookie = resp.getheader("Set-Cookie")
    assert cookie.startswith(f"{COOKIE}={TOKEN};") and "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    resp, _ = _req(server, "/", cookie=False, headers={"Cookie": 'bad"cookie;;=='})
    assert resp.status == 401
    assert server.login_url == f"{server.origin}/?t={TOKEN}"


def test_pages_and_api_with_security_headers(server):
    resp, body = _req(server, "/")
    assert resp.status == 200 and b"/static/app.js" in body
    assert resp.getheader("Content-Security-Policy") == CSP
    assert resp.getheader("X-Content-Type-Options") == "nosniff"
    assert resp.getheader("X-Frame-Options") == "DENY"
    assert resp.getheader("Referrer-Policy") == "no-referrer"
    assert resp.getheader("Cache-Control") == "no-store"

    resp, body = _req(server, "/static/app.js")
    assert resp.status == 200 and resp.getheader("Content-Type").startswith("text/javascript")
    assert b"innerHTML" not in body
    assert _req(server, "/static/app.css")[0].status == 200
    assert _req(server, "/static/../server.py")[0].status == 404
    assert _req(server, "/nope")[0].status == 404

    resp, body = _req(server, "/api/overview")
    assert resp.status == 200 and json.loads(body)["program"] == "acme"
    resp, body = _req(server, "/api/finding?id=HK-0001")
    assert resp.status == 200 and json.loads(body)["finding"]["id"] == "HK-0001"
    resp, body = _req(server, "/api/finding?id=HK-0042")
    assert resp.status == 404 and "not found" in json.loads(body)["error"]
    for path in ROUTES:
        if path not in ("/api/finding", "/api/evidence", "/api/node"):
            assert _req(server, path)[0].status == 200, path

    resp, body = _req(server, "/", method="HEAD")
    assert resp.status == 200 and body == b""


def test_cross_site_and_wrong_host_are_refused(server):
    assert _req(server, "/api/overview", headers={"Host": "evil.example:80"})[0].status == 421
    assert _req(server, "/", headers={"Origin": "https://evil.example"})[0].status == 403
    own = {"Origin": server.origin}
    assert _req(server, "/api/overview", headers=own)[0].status == 200
    assert _req(server, "/", headers={"Sec-Fetch-Site": "cross-site"})[0].status == 403
    assert _req(server, "/", headers={"Sec-Fetch-Site": "same-site"})[0].status == 403
    assert _req(server, "/", headers={"Sec-Fetch-Site": "same-origin"})[0].status == 200
    for method in ("PUT", "PATCH", "DELETE"):
        assert _req(server, "/api/overview", method=method)[0].status == 405


def test_route_errors_do_not_leak(server, monkeypatch):
    def boom(ws, q):
        raise RuntimeError("secret detail")

    monkeypatch.setitem(ROUTES, "/api/overview", boom)
    resp, body = _req(server, "/api/overview")
    assert resp.status == 500 and b"secret detail" not in body


# --- CLI ---------------------------------------------------------------------------
def test_cli_serves_until_interrupted(home, monkeypatch):  # noqa: F811
    _full(home)
    opened = []

    def stop(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(DashboardServer, "serve_forever", stop)
    monkeypatch.setattr("huntkit.godmode.dashboard.cli.webbrowser.open", opened.append)
    result = runner.invoke(app, ["godmode", "dashboard", "-p", "acme", "--port", "0"])
    assert result.exit_code == 0, result.output
    assert "?t=" in result.output and "dashboard stopped" in result.output
    assert len(opened) == 1 and "?t=" in opened[0]

    quiet = runner.invoke(app, ["godmode", "dashboard", "-p", "acme", "--port", "0", "--no-open"])
    assert quiet.exit_code == 0 and len(opened) == 1


def test_cli_errors(home):  # noqa: F811
    Workspace.open("a", base=home)
    bad = runner.invoke(app, ["godmode", "dashboard", "-p", "a", "--host", "10.0.0.1"])
    assert bad.exit_code == 1 and "loopback" in bad.output
    Workspace.open("b", base=home)
    assert runner.invoke(app, ["godmode", "dashboard"]).exit_code == 2


def test_dashboard_is_a_paid_feature(home, real_license):  # noqa: F811
    assert runner.invoke(app, ["godmode", "dashboard", "--no-open"]).exit_code != 0
