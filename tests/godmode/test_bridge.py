import base64
import http.client
import json
import socket
import threading

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.core.workspace import Workspace
from huntkit.godmode.bridge import server as srv_mod
from huntkit.godmode.bridge.server import BadItem, BridgeError, BridgeServer, new_token, parse_item
from huntkit.godmode.bridge.session import (
    Session,
    read_session,
    remove_session,
    session_path,
    write_session,
)
from huntkit.godmode.traffic.store import load_exchanges
from huntkit.utils import terminal as term

runner = CliRunner()
TOKEN = new_token()


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


LOGIN = {
    "url": "https://app.acme.com/api/login?token=s3cret",
    "method": "POST",
    "request": b64(
        "POST /api/login?token=s3cret HTTP/1.1\r\nHost: app.acme.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=hunter2"
    ),
    "response": b64("HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n"),
}


@pytest.fixture
def bridge(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    server = BridgeServer(ws, token=TOKEN, port=0, max_body=4096, max_items=3)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def call(server, method, path, body=None, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    hdrs = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
    hdrs.update(headers or {})
    hdrs = {k: v for k, v in hdrs.items() if v is not None}
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    payload = json.loads(resp.read() or b"{}")
    conn.close()
    return resp.status, payload


def test_ingest_redacts_and_scopes(bridge):
    evil = {"url": "https://evil.example/", "request": b64("GET / HTTP/1.1\r\n\r\n")}
    bad = {"url": "ftp://x", "request": b64("x")}
    status, body = call(bridge, "POST", "/v1/exchanges", {"items": [LOGIN, evil, bad]})
    assert status == 200, body
    assert (body["received"], body["added"], body["out_of_scope"], body["rejected"]) == (3, 1, 1, 1)
    assert "http(s) URL" in body["errors"][0]
    (audited,) = bridge.ws.gateway().audit.entries()  # type: ignore[union-attr]
    assert (audited["actor"], audited["target"], audited["allowed"]) == (
        "burp-bridge",
        "evil.example",
        False,
    )

    (stored,) = load_exchanges(bridge.ws)
    assert stored.source == "burp-live" and stored.status == 302 and stored.method == "POST"
    dumped = json.dumps(stored.to_dict())
    assert "hunter2" not in dumped and "s3cret" not in dumped

    status, body = call(bridge, "POST", "/v1/exchanges", {"items": [LOGIN]})
    assert body["duplicates"] == 1

    status, session = call(bridge, "GET", "/v1/session")
    assert status == 200
    assert session["program"] == "acme" and session["scope"] == ["*.acme.com"]
    assert session["stats"]["received"] == 4 and session["stats"]["batches"] == 2


@pytest.mark.parametrize(
    ("headers", "code"),
    [
        ({"Authorization": None}, 401),
        ({"Authorization": "Bearer nope"}, 401),
        ({"Authorization": f"Basic {TOKEN}"}, 401),
        ({"Origin": "https://evil.example"}, 403),
        ({"Host": "evil.example"}, 421),
    ],
)
def test_guards(bridge, headers, code):
    status, body = call(bridge, "GET", "/v1/session", headers=headers)
    assert status == code and body["error"]


def test_unauthenticated_post_is_refused(bridge):
    status, body = call(bridge, "POST", "/v1/exchanges", headers={"Authorization": None}, raw=b"")
    assert status == 401


def test_request_validation(bridge):
    assert call(bridge, "GET", "/v1/nope")[0] == 404
    assert call(bridge, "POST", "/v1/nope", {"items": []})[0] == 404
    assert (
        call(bridge, "POST", "/v1/exchanges", {"items": []}, {"Content-Type": "text/plain"})[0]
        == 415
    )
    assert call(bridge, "POST", "/v1/exchanges", raw=b"x" * 5000)[0] == 413
    assert call(bridge, "POST", "/v1/exchanges", raw=b"{nope")[0] == 400
    assert call(bridge, "POST", "/v1/exchanges", {"items": "x"})[0] == 400
    assert call(bridge, "POST", "/v1/exchanges", [1])[0] == 400
    assert call(bridge, "POST", "/v1/exchanges", {"items": [LOGIN] * 4})[0] == 413


def _headers_only(bridge, length: int, body: bytes = b"", *, half_close: bool = False):
    conn = http.client.HTTPConnection("127.0.0.1", bridge.port, timeout=5)
    conn.putrequest("POST", "/v1/exchanges", skip_accept_encoding=True)
    conn.putheader("Authorization", f"Bearer {TOKEN}")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(length))
    conn.endheaders(body or None)
    if half_close:
        conn.sock.shutdown(socket.SHUT_WR)
    resp = conn.getresponse()
    status = resp.status
    conn.close()
    return status


def test_oversized_bodies_get_a_413_not_a_reset(bridge, monkeypatch):
    for _ in range(20):  # the reset was a race; repeat to catch it
        assert call(bridge, "POST", "/v1/exchanges", raw=b"x" * 5000)[0] == 413
    # past the drain limit nothing is read; the client sent no body here
    assert _headers_only(bridge, 10**9) == 413
    # a client that stops sending early, or not at all, still gets its answer
    assert _headers_only(bridge, 5000, b"x" * 100, half_close=True) == 413
    monkeypatch.setattr(srv_mod, "DRAIN_TIMEOUT", 0.2)
    assert _headers_only(bridge, 5000) == 413


def test_missing_content_length(bridge):
    conn = http.client.HTTPConnection("127.0.0.1", bridge.port, timeout=5)
    conn.putrequest("POST", "/v1/exchanges", skip_accept_encoding=True)
    conn.putheader("Authorization", f"Bearer {TOKEN}")
    conn.putheader("Content-Type", "application/json")
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 411
    conn.close()


@pytest.mark.parametrize(
    ("item", "match"),
    [
        ("x", "object"),
        ({"url": 5}, "http"),
        ({"url": "https://a"}, "request is required"),
        ({"url": "https://a", "request": 5}, "base64 string"),
        ({"url": "https://a", "request": "!!"}, "not valid base64"),
        ({"url": "https://a", "request": b64("x"), "method": 3}, "method"),
        ({"url": "https://a", "request": b64("x"), "status": "200"}, "status"),
    ],
)
def test_parse_item_errors(item, match):
    with pytest.raises(BadItem, match=match):
        parse_item(item)


def test_parse_item_ok():
    url, req, resp, method, status = parse_item(
        {"url": "HTTPS://a", "request": b64("GET / HTTP/1.1"), "status": 200}
    )
    assert (url, req, resp, method, status) == ("HTTPS://a", "GET / HTTP/1.1", "", "", 200)


def test_server_refuses_unsafe_settings(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    with pytest.raises(BridgeError, match="loopback only"):
        BridgeServer(ws, token=TOKEN, host="0.0.0.0", port=0)  # nosec B104 - asserting refusal
    with pytest.raises(BridgeError, match="must be an IP"):
        BridgeServer(ws, token=TOKEN, host="localhost", port=0)
    with pytest.raises(BridgeError, match="too short"):
        BridgeServer(ws, token="short", port=0)


def test_ipv6_url(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    try:
        server = BridgeServer(ws, token=TOKEN, host="::1", port=0)
    except OSError:
        pytest.skip("no IPv6 loopback")
    assert server.url.startswith("http://[::1]:")
    server.server_close()


# ---- session file ----------------------------------------------------------


def test_session_roundtrip(tmp_path):
    path = tmp_path / "cfg" / "bridge.json"
    assert read_session(path) is None
    session = Session("http://127.0.0.1:1", TOKEN, "acme", 42)
    write_session(session, path)
    write_session(session, path)  # replaces an existing file
    assert read_session(path) == session
    path.write_text("{}")
    assert read_session(path) is None
    remove_session(path)
    remove_session(path)
    assert not path.exists()
    assert session_path().name == "bridge.json"


# ---- CLI -------------------------------------------------------------------


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(term.console, "_width", 200)
    return tmp_path


def test_cli_serve_runs_and_cleans_up(home, monkeypatch):
    runner.invoke(app, ["init", "acme", "-s", "*.acme.com"])
    seen = {}

    def fake_serve(self):
        seen["session"] = read_session()
        self.ingest([LOGIN])
        raise KeyboardInterrupt

    monkeypatch.setattr(BridgeServer, "serve_forever", fake_serve)
    result = runner.invoke(app, ["godmode", "bridge", "serve", "--port", "0"])
    assert result.exit_code == 0, result.output
    assert "loopback only" in result.stdout
    assert "1 received, 1 added" in result.stdout
    assert seen["session"].program == "acme"
    assert read_session() is None  # removed on exit


def test_cli_serve_needs_scope_and_workspace(home):
    result = runner.invoke(app, ["godmode", "bridge", "serve"])
    assert result.exit_code == 2 and "no workspace selected" in result.output
    runner.invoke(app, ["init", "acme"])
    result = runner.invoke(app, ["godmode", "bridge", "serve", "-p", "acme"])
    assert result.exit_code == 2 and "no in-scope entries" in result.output


def test_cli_serve_reports_bind_errors(home, monkeypatch):
    runner.invoke(app, ["init", "acme", "-s", "*.acme.com"])
    result = runner.invoke(app, ["godmode", "bridge", "serve", "--host", "0.0.0.0"])  # nosec B104
    assert result.exit_code == 1 and "refusing to bind 0.0.0.0" in result.output


def test_cli_info(home):
    result = runner.invoke(app, ["godmode", "bridge", "info"])
    assert result.exit_code == 1 and "no bridge running" in result.output
    write_session(Session("http://127.0.0.1:9", TOKEN, "acme", 7))
    result = runner.invoke(app, ["godmode", "bridge", "info"])
    assert result.exit_code == 0 and TOKEN not in result.stdout and TOKEN[:4] in result.stdout
    result = runner.invoke(app, ["godmode", "bridge", "info", "--show-token"])
    assert TOKEN in result.stdout


def test_bridge_is_a_paid_feature(home, real_license):
    result = runner.invoke(app, ["godmode", "bridge", "serve"])
    assert result.exit_code == 3 and "needs a God Mode license" in result.output


def test_handler_logs_through_logging(bridge, caplog):
    caplog.set_level("DEBUG", logger=srv_mod.log.name)
    call(bridge, "GET", "/v1/session")
    assert any("bridge" in r.getMessage() for r in caplog.records)


def test_an_item_with_a_bad_port_is_rejected_alone(bridge):
    bad = {"url": "https://a.acme.com:99999/", "request": b64("GET / HTTP/1.1\r\n\r\n")}
    status, body = call(bridge, "POST", "/v1/exchanges", {"items": [bad, LOGIN]})
    assert status == 200 and body["added"] == 1 and body["rejected"] == 1
    assert "bad port" in body["errors"][0]


def test_a_stalled_body_is_cut_off(bridge, monkeypatch):
    import socket

    from huntkit.godmode.bridge import server as bridge_mod

    monkeypatch.setattr(bridge_mod, "BODY_TIMEOUT", 0.2)
    with socket.create_connection(("127.0.0.1", bridge.port), timeout=5) as sock:
        sock.sendall(
            (
                "POST /v1/exchanges HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{bridge.port}\r\n"
                f"Authorization: Bearer {TOKEN}\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 100\r\n\r\n{"
            ).encode()
        )
        assert sock.recv(4096) == b""  # closed without an answer
