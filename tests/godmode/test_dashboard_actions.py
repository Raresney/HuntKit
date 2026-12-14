"""Dashboard actions: draft approval, verdicts and plan steps over POST."""

from __future__ import annotations

import json
import socket

import pytest

from huntkit.godmode.dashboard import actions
from huntkit.godmode.dashboard import server as srv_mod
from huntkit.godmode.dashboard.server import CSRF_HEADER, MAX_ACTION_BODY
from huntkit.godmode.drafts.store import load_draft
from huntkit.godmode.evidence.store import create_plan, load_plan, load_verdict
from huntkit.godmode.licensing import gate
from huntkit.policy import AuditLog

from .test_dashboard import _req, server  # noqa: F401


def _csrf(srv) -> str:
    resp, body = _req(srv, "/api/session")
    assert resp.status == 200
    return json.loads(body)["csrf"]


def _post(srv, path, payload, *, headers=None, raw=None):
    sent = {
        "Origin": srv.origin,
        "Content-Type": "application/json",
        CSRF_HEADER: srv.csrf,
    }
    sent.update(headers or {})
    sent = {k: v for k, v in sent.items() if v is not None}
    body = raw if raw is not None else json.dumps(payload).encode()
    resp, out = _req(srv, path, method="POST", headers=sent, body=body)
    return resp.status, json.loads(out) if out.startswith((b"{", b"[")) else out.decode()


def test_session_hands_out_the_csrf_token_only_when_signed_in(server):  # noqa: F811
    assert _csrf(server) == server.csrf and server.csrf != server.token
    assert _req(server, "/api/session", cookie=False)[0].status == 401


def test_post_guards(server):  # noqa: F811
    path = "/api/actions/draft-status"
    ok = {"id": "DR-0000000000", "status": "approved"}
    assert _post(server, path, ok, headers={"Origin": "https://evil.example"})[0] == 403
    assert _post(server, path, ok, headers={"Origin": ""})[0] == 403
    code, body = _post(server, path, ok, headers={"Origin": None})
    assert code == 403 and "own Origin" in body
    assert _post(server, path, ok, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert _post(server, path, ok, headers={CSRF_HEADER: "wrong"})[0] == 403
    assert _post(server, path, ok, headers={CSRF_HEADER: ""})[0] == 403
    assert _post(server, path, ok, headers={"Content-Type": "text/plain"})[0] == 415
    assert (
        _post(server, path, ok, headers={"Content-Type": "application/x-www-form-urlencoded"})[0]
        == 415
    )
    assert _post(server, path, None, raw=b"not json")[0] == 400
    assert _post(server, path, None, raw=b"[1, 2]")[0] == 400
    assert _post(server, "/api/actions/nope", ok)[0] == 404
    assert _post(server, "/api/overview", ok)[0] == 404

    resp, _ = _req(
        server,
        path,
        method="POST",
        cookie=False,
        headers={
            "Origin": server.origin,
            "Content-Type": "application/json",
            CSRF_HEADER: server.csrf,
        },
        body=b"{}",
    )
    assert resp.status == 401


def test_post_body_limits(server):  # noqa: F811
    path = "/api/actions/draft-status"
    headers = {
        "Origin": server.origin,
        "Content-Type": "application/json",
        CSRF_HEADER: server.csrf,
    }
    # announce a body that is too large but send none, so nothing is left unread
    big = {**headers, "Content-Length": str(MAX_ACTION_BODY + 1)}
    assert _req(server, path, method="POST", headers=big)[0].status == 413
    bad = {**headers, "Content-Length": "x"}
    assert _req(server, path, method="POST", headers=bad)[0].status == 413


def test_a_stalled_body_times_out(server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(srv_mod, "BODY_TIMEOUT", 0.2)
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.sendall(
            (
                "POST /api/actions/verdict HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Origin: {server.origin}\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 100\r\n\r\n{"
            ).encode()
        )
        reply = sock.recv(4096)
    assert reply.startswith(b"HTTP/1.0 401") or reply.startswith(b"HTTP/1.1 401")


def test_approve_and_reject_drafts(server):  # noqa: F811
    ws = server.ws
    draft_id = json.loads(_req(server, "/api/drafts")[1])[0]["id"]
    path = "/api/actions/draft-status"
    code, body = _post(server, path, {"id": draft_id, "status": "approved"})
    assert code == 200 and body[0]["status"] == "approved"
    assert load_draft(ws, draft_id).status == "approved"  # type: ignore[union-attr]
    code, body = _post(server, path, {"id": draft_id, "status": "rejected"})
    assert code == 200 and load_draft(ws, draft_id).status == "rejected"  # type: ignore[union-attr]

    code, body = _post(server, path, {"id": draft_id, "status": "delivered"})
    assert code == 400 and "approved or rejected" in body["error"]
    code, body = _post(server, path, {"id": "DR-0000000000", "status": "approved"})
    assert code == 400 and "no draft" in body["error"]
    code, body = _post(server, path, {"id": 7, "status": "approved"})
    assert code == 400 and "must be text" in body["error"]
    code, body = _post(server, path, {"status": "approved"})
    assert code == 400 and "id is required" in body["error"]

    audit = AuditLog(ws.path("audit.jsonl")).entries()
    reviews = [e for e in audit if e.get("action") == "draft.review" and e["kind"] == "outcome"]
    assert [e["outcome"] for e in reviews] == ["approved", "rejected"]
    assert {e["actor"] for e in reviews} == {"operator"}

    ws.path("engagement.yaml").write_text("permissions:\n  deny: [draft.review]\n")
    code, body = _post(server, path, {"id": draft_id, "status": "approved"})
    assert code == 400 and "policy refused" in body["error"]
    assert load_draft(ws, draft_id).status == "rejected"  # type: ignore[union-attr]


def test_verdicts_go_through_the_gateway(server):  # noqa: F811
    ws = server.ws
    path = "/api/actions/verdict"
    code, body = _post(
        server, path, {"finding": "HK-0001", "verdict": "refuted", "note": "200 but empty"}
    )
    assert code == 200 and body["verdict"]["verdict"] == "refuted"
    assert body["verdict"]["actor"] == "operator" and body["assessment"]["status"] == "refuted"

    code, body = _post(server, path, {"finding": "HK-0001", "verdict": "confirmed"})
    assert code == 400 and "indicator" in body["error"]
    code, body = _post(server, path, {"finding": "HK-0001", "verdict": "maybe"})
    assert code == 400 and "verdict must be one of" in body["error"]
    code, body = _post(
        server, path, {"finding": "HK-0001", "verdict": "refuted", "note": "x" * 3000}
    )
    assert code == 400 and "longer than" in body["error"]
    assert _post(server, path, {"finding": "HK-0042", "verdict": "refuted"})[0] == 400
    assert _post(server, path, {"finding": "../x", "verdict": "refuted"})[0] == 404

    code, body = _post(server, path, {"finding": "HK-0001", "verdict": "clear"})
    assert code == 200 and body["verdict"] is None and load_verdict(ws, "HK-0001") is None

    audit = AuditLog(ws.path("audit.jsonl")).entries()
    outcomes = [e.get("outcome") for e in audit if e.get("action") == "finding.verdict"]
    assert "refuted" in outcomes and "cleared" in outcomes

    ws.path("engagement.yaml").write_text("permissions:\n  deny: [finding.verdict]\n")
    code, body = _post(server, path, {"finding": "HK-0001", "verdict": "refuted"})
    assert code == 400 and "policy refused" in body["error"]


def test_plan_steps(server):  # noqa: F811
    ws = server.ws
    path = "/api/actions/plan-step"
    code, body = _post(server, path, {"finding": "HK-0001", "step": "S1", "status": "done"})
    assert code == 400 and "has no plan" in body["error"]

    create_plan(ws, ws.gateway(), "operator", "HK-0001", playbook="idor")
    code, body = _post(
        server, path, {"finding": "HK-0001", "step": "s1", "status": "skipped", "note": "n/a"}
    )
    assert code == 200 and body["plan"]["steps"][0]["status"] == "skipped"
    step = load_plan(ws, "HK-0001").step("S1")  # type: ignore[union-attr]
    assert step.status == "skipped" and step.note == "n/a"
    code, body = _post(server, path, {"finding": "HK-0001", "step": "S1", "status": "todo"})
    assert code == 200 and load_plan(ws, "HK-0001").step("S1").note == "n/a"  # type: ignore[union-attr]

    code, body = _post(server, path, {"finding": "HK-0001", "step": "S1", "status": "won"})
    assert code == 400 and "status must be one of" in body["error"]
    code, body = _post(server, path, {"finding": "HK-0001", "step": "S99", "status": "done"})
    assert code == 400 and "no step" in body["error"]


def test_actions_check_the_license(server, monkeypatch):  # noqa: F811
    class Partial:
        def grants(self, feature):
            return feature == "web_dashboard"

    monkeypatch.setattr(gate, "current_state", lambda: Partial())
    for path, payload in (
        ("/api/actions/draft-status", {"id": "DR-0000000000", "status": "approved"}),
        ("/api/actions/verdict", {"finding": "HK-0001", "verdict": "refuted"}),
        ("/api/actions/plan-step", {"finding": "HK-0001", "step": "S1", "status": "done"}),
    ):
        code, body = _post(server, path, payload)
        assert code == 403 and "license does not include" in body["error"], path


def test_action_errors_do_not_leak(server, monkeypatch):  # noqa: F811
    def boom(ws, payload):
        raise RuntimeError("secret detail")

    monkeypatch.setitem(actions.ACTIONS, "/api/actions/verdict", boom)
    code, body = _post(server, "/api/actions/verdict", {})
    assert code == 500 and "secret detail" not in json.dumps(body)


@pytest.mark.parametrize("name", sorted(actions.ACTIONS))
def test_every_action_is_wired_in_the_page(name):
    from importlib import resources

    js = resources.files("huntkit.godmode.dashboard").joinpath("static/app.js").read_text("utf-8")
    assert name in js and "X-HuntKit-CSRF" in js and "innerHTML" not in js
