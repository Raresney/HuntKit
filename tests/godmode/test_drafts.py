"""G4 Repeater drafts: building, storage, the repeater agent, the CLI, the bridge."""

from __future__ import annotations

import json
import threading

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.core.config import Config
from huntkit.core.workspace import Workspace
from huntkit.godmode.agents import AgentLLM, Budget, run_investigation
from huntkit.godmode.agents.roles import check_drafts
from huntkit.godmode.bridge.server import BridgeServer
from huntkit.godmode.drafts import (
    APPROVED,
    DELIVERED,
    PROPOSED,
    REJECTED,
    Draft,
    DraftError,
    build_draft,
    load_draft,
    load_drafts,
    next_deliverable,
    save_drafts,
    set_status,
)
from huntkit.godmode.drafts.store import mark_delivered
from huntkit.godmode.traffic.importers import parse_burp
from huntkit.godmode.traffic.store import import_exchanges, load_exchanges
from huntkit.policy import AuditLog
from huntkit.utils import terminal as term

from .test_agents import Scripted, _happy_scripts, _j
from .test_bridge import TOKEN, call
from .traffic_fixtures import sample_burp

runner = CliRunner()


def _ws(tmp_path, name="acme") -> Workspace:
    ws = Workspace.open(name, base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    import_exchanges(ws, parse_burp(sample_burp()))
    return ws


def _orders(ws):
    return next(e for e in load_exchanges(ws) if "1042" in e.url)


def _audit(ws):
    return AuditLog(ws.path("audit.jsonl")).entries()


# --- building ----------------------------------------------------------------------
def test_build_draft_applies_changes_and_keeps_the_host(tmp_path):
    base = _orders(_ws(tmp_path))
    draft = build_draft(
        base,
        {
            "path": "/api/users/77/orders",
            "query": {"sort": None, "limit": "5"},
            "headers": {"Cookie": None, "X-Debug": "1"},
        },
        title="Other user's orders\n",
        rationale="  numeric id  ",
    )
    assert draft.url == "https://app.acme.com/api/users/77/orders?limit=5"
    assert draft.host == "app.acme.com" and draft.base_exchange == base.id
    names = [n.lower() for n, _ in draft.headers]
    assert "cookie" not in names and "host" not in names and "x-debug" in names
    assert draft.title == "Other user's orders" and draft.rationale == "numeric id"
    assert draft.id.startswith("DR-") and not draft.unsafe
    raw = draft.raw()
    assert raw.startswith("GET /api/users/77/orders?limit=5 HTTP/1.1\r\nHost: app.acme.com\r\n")
    assert "Content-Length" not in raw and raw.endswith("\r\n\r\n")


def test_build_draft_accepts_a_full_url_on_the_same_host(tmp_path):
    base = _orders(_ws(tmp_path))
    draft = build_draft(base, {"path": "https://app.acme.com/api/users/77/orders"}, title="t")
    assert draft.host == "app.acme.com"
    assert draft.raw().startswith("GET /api/users/77/orders")


def test_draft_body_method_and_roundtrip(tmp_path):
    base = _orders(_ws(tmp_path))
    draft = build_draft(base, {"method": "delete", "body": "{}"}, title="t")
    assert draft.unsafe and "Content-Length: 2\r\n" in draft.raw()
    assert Draft.from_dict(json.loads(json.dumps(draft.to_dict()))) == draft
    assert build_draft(base, None, title="").title == "untitled"
    assert build_draft(base, {"body": None}, title="x").body == ""
    assert build_draft(base, {}, title=None).title == "untitled"  # type: ignore[arg-type]
    assert build_draft(base, {"method": "POST"}, title="t").unsafe
    with pytest.raises(DraftError, match="unknown status"):
        draft.with_status("sent")


def test_query_changes_keep_repeated_parameters():
    from huntkit.godmode.drafts.model import _query

    assert _query({"x": "1"}, "a=1&a=2&b=3") == "a=1&a=2&b=3&x=1"
    assert _query({"a": "9"}, "a=1&b=3&a=2") == "a=9&b=3"
    assert _query({"a": None}, "a=1&b=3&a=2") == "b=3"


def test_redacted_headers_are_listed(tmp_path):
    ws = _ws(tmp_path)
    login = next(e for e in load_exchanges(ws) if "login" in e.url)
    assert "Cookie" in build_draft(login, {}, title="t").redacted_headers


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ("x", "changes must be an object"),
        ({"host": "evil.example"}, "unknown change"),
        ({"method": "TRACE"}, "not allowed"),
        ({"method": 1}, "must be a string"),
        ({"path": "//evil.example/x"}, "single /"),
        ({"path": "x"}, "single /"),
        ({"path": "https://evil.example/x"}, "different host"),
        ({"path": "ftp://app.acme.com/x"}, "not a valid URL or path"),
        ({"path": "/a?b=1"}, "may not contain"),
        ({"path": "/a\r\nX: 1"}, "control characters"),
        ({"path": "/" + "a" * 2001}, "over 2000"),
        ({"query": ["a"]}, "query must be an object"),
        ({"headers": "x"}, "headers must be an object"),
        ({"headers": {"Bad Name": "1"}}, "bad header name"),
        ({"headers": {"Host": "evil.example"}}, "set by the request"),
        ({"headers": {"Authorization": "Bearer forged"}}, "not given a value"),
        ({"headers": {"X-A": "1\r\nX-B: 2"}}, "control characters"),
        ({"body": 3}, "body must be a string"),
        ({"body": "a" * 20_001}, "over 20000"),
    ],
)
def test_build_draft_refuses_unsafe_changes(tmp_path, changes, message):
    with pytest.raises(DraftError, match=message):
        build_draft(_orders(_ws(tmp_path)), changes, title="t")


# --- storage -----------------------------------------------------------------------
def test_store_scopes_dedupes_and_moves_status(tmp_path):
    ws = _ws(tmp_path)
    base = _orders(ws)
    draft = build_draft(base, {"path": "/api/users/77/orders"}, title="idor")
    off = Draft.from_dict({**draft.to_dict(), "url": "https://evil.example/", "id": ""})
    gw = ws.gateway()
    saved = save_drafts(ws, gw, "tester", [draft, off])
    assert [d.id for d in saved.added] == [draft.id] and "evil.example" in saved.refused[0]
    assert save_drafts(ws, gw, "tester", [draft]).duplicates == 1
    assert load_draft(ws, draft.id) == draft and load_drafts(ws, APPROVED) == []

    refused = [e for e in _audit(ws) if e["action"] == "draft.create" and e.get("allowed") is False]
    assert refused[0]["target"] == "evil.example"

    assert next_deliverable(ws, gw, "bridge") is None
    assert set_status(ws, gw, "operator", draft.id, APPROVED).status == APPROVED
    assert set_status(ws, gw, "operator", draft.id, APPROVED).status == APPROVED  # no-op
    assert next_deliverable(ws, gw, "bridge") == load_draft(ws, draft.id)
    assert mark_delivered(ws, gw, "bridge", draft.id).status == DELIVERED
    assert next_deliverable(ws, gw, "bridge") is None
    outcomes = [e for e in _audit(ws) if e["kind"] == "outcome" and e["action"] == "draft.deliver"]
    assert outcomes[0]["evidence_id"] == draft.id

    with pytest.raises(DraftError, match="status must be"):
        set_status(ws, gw, "operator", draft.id, PROPOSED)
    with pytest.raises(DraftError, match="cannot become"):
        set_status(ws, gw, "operator", draft.id, REJECTED)
    with pytest.raises(DraftError, match="no draft"):
        set_status(ws, gw, "operator", "DR-0000000000", APPROVED)
    with pytest.raises(DraftError, match="no draft"):
        mark_delivered(ws, gw, "bridge", "DR-0000000000")
    with pytest.raises(DraftError, match="not a draft id"):
        load_draft(ws, "../etc")
    assert load_drafts(Workspace.open("empty", base=tmp_path)) == []


def test_reviews_go_through_the_gateway(tmp_path):
    ws = _ws(tmp_path)
    draft = build_draft(_orders(ws), {}, title="t")
    gw = ws.gateway()
    save_drafts(ws, gw, "tester", [draft])
    with pytest.raises(DraftError, match="agents cannot"):
        set_status(ws, gw, "repeater", draft.id, APPROVED)
    set_status(ws, gw, "operator", draft.id, APPROVED)
    set_status(ws, gw, "operator", draft.id, APPROVED)  # no-op, nothing logged
    reviews = [e for e in _audit(ws) if e["action"] == "draft.review"]
    assert [e["kind"] for e in reviews] == ["decision", "outcome"]
    assert reviews[1]["outcome"] == "approved" and reviews[1]["evidence_id"] == draft.id

    ws.set_scope(["*.other.com"], [])
    with pytest.raises(DraftError, match="policy refused the review: out of scope"):
        set_status(ws, ws.gateway(), "operator", draft.id, REJECTED)
    assert load_draft(ws, draft.id).status == APPROVED  # type: ignore[union-attr]


def test_delivery_rechecks_scope(tmp_path):
    ws = _ws(tmp_path)
    draft = build_draft(_orders(ws), {}, title="t")
    save_drafts(ws, ws.gateway(), "tester", [draft])
    set_status(ws, ws.gateway(), "operator", draft.id, APPROVED)
    ws.set_scope(["*.other.com"], [])
    assert next_deliverable(ws, ws.gateway(), "bridge") is None
    denied = [e for e in _audit(ws) if e["action"] == "draft.deliver"]
    assert denied and not denied[-1]["allowed"]


# --- the repeater agent ------------------------------------------------------------
def test_check_drafts_drops_bad_items(tmp_path):
    ws = _ws(tmp_path)
    exchanges = {e.id: e for e in load_exchanges(ws)}
    base = _orders(ws).id
    drafts, dropped = check_drafts(
        {
            "drafts": [
                {"base_exchange": base, "title": "ok", "changes": {"path": "/api/users/77/orders"}},
                "nope",
                {"base_exchange": "missing", "title": "x"},
                {"base_exchange": base},
                {"base_exchange": base, "title": "bad", "changes": {"headers": {"Host": "x"}}},
            ]
        },
        exchanges,
        investigation="INV-1",
    )
    assert [d.title for d in drafts] == ["ok"] and drafts[0].investigation == "INV-1"
    assert len(dropped) == 4 and any("bad" in d for d in dropped)
    assert check_drafts({}, exchanges) == ([], ["final answer has no drafts list"])


def test_check_drafts_repairs_a_full_url_or_endpoint_key_in_path(tmp_path):
    ws = _ws(tmp_path)
    exchanges = {e.id: e for e in load_exchanges(ws)}
    base = _orders(ws)
    origin = base.origin
    other = "/api/users/77/orders"
    template = other.replace("77", "{int}")

    def one(path):
        item = {"base_exchange": base.id, "title": "t", "changes": {"path": path}}
        return check_drafts({"drafts": [item]}, exchanges)

    query = "?" + base.url.split("?")[1]  # the base query is kept
    assert one(f"{origin}{other}")[0][0].url == f"{origin}{other}{query}"
    assert one(f"GET {origin}{other}")[0][0].url == f"{origin}{other}{query}"
    # the endpoint key itself means the path does not change
    assert one(f"GET {origin}{template}")[0][0].url == base.url
    # a full URL on the base host keeps any query it carried, folded onto the base's
    assert one(f"{origin}{other}?a=1")[0][0].url == f"{origin}{other}{query}&a=1"
    # another origin is refused: a draft must never leave the base host
    assert "different host" in one(f"https://evil.example{other}")[1][0]
    # a leftover placeholder is still refused
    assert "placeholder" in one("/api/users/{int}/x")[1][0]


def _draft_scripts(ws) -> dict[str, list[str]]:
    scripts = _happy_scripts(ws)
    base = _orders(ws).id
    scripts["Role: Repeater drafter"] = [
        _j(
            {
                "final": {
                    "drafts": [
                        {
                            "hypothesis": "Orders of another user",
                            "base_exchange": base,
                            "title": "Read user 77's orders",
                            "expect": "200 with someone else's orders",
                            "changes": {"path": "/api/users/77/orders"},
                        },
                        {"base_exchange": base, "title": "x", "changes": {"method": "TRACE"}},
                    ]
                }
            }
        ),
    ]
    return scripts


def _llm(ws, provider):
    return AgentLLM(provider, Config(), ws.gateway(), Budget(), model="s1")


def test_investigation_with_drafts(tmp_path):
    ws = _ws(tmp_path)
    inv = run_investigation(ws, _llm(ws, Scripted(_draft_scripts(ws))), drafts=True)
    assert inv.status == "done" and len(inv.drafts) == 1
    stored = load_draft(ws, inv.drafts[0])
    assert stored is not None and stored.status == PROPOSED and stored.author == "repeater"
    assert stored.investigation == inv.id
    assert any("TRACE" in d for d in inv.dropped)


def test_investigation_reports_drafts_refused_by_policy(tmp_path):
    ws = _ws(tmp_path)
    ws.path("engagement.yaml").write_text("permissions:\n  deny: [draft.create]\n")
    inv = run_investigation(ws, _llm(ws, Scripted(_draft_scripts(ws))), drafts=True)
    assert inv.drafts == [] and any("refused by policy" in d for d in inv.dropped)


def test_investigation_without_drafts_flag_skips_the_agent(tmp_path):
    ws = _ws(tmp_path)
    inv = run_investigation(ws, _llm(ws, Scripted(_happy_scripts(ws))))
    assert inv.status == "done" and inv.drafts == [] and load_drafts(ws) == []


# --- CLI ---------------------------------------------------------------------------
@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(term.console, "_width", 250)
    return tmp_path


def test_cli_agents_run_with_drafts_then_review(home, monkeypatch):
    ws = _ws(home)
    prov = Scripted(_draft_scripts(ws))
    monkeypatch.setattr("huntkit.godmode.agents.cli.get_provider", lambda name: prov)
    result = runner.invoke(app, ["godmode", "agents", "run", "-p", "acme", "--drafts"])
    assert result.exit_code == 0, result.output
    assert "1 Repeater draft(s) proposed" in result.output
    draft_id = load_drafts(ws)[0].id

    listed = runner.invoke(app, ["godmode", "drafts", "list", "-p", "acme"])
    assert listed.exit_code == 0 and draft_id in listed.output
    shown = runner.invoke(app, ["godmode", "drafts", "show", draft_id, "-p", "acme"])
    assert shown.exit_code == 0 and "GET /api/users/77/orders?sort=date HTTP/1.1" in shown.output
    assert "fill in Burp" in shown.output

    ok = runner.invoke(app, ["godmode", "drafts", "approve", draft_id, "-p", "acme"])
    assert ok.exit_code == 0 and load_draft(ws, draft_id).status == APPROVED  # type: ignore[union-attr]
    rejected = runner.invoke(app, ["godmode", "drafts", "reject", draft_id, "-p", "acme"])
    assert rejected.exit_code == 0 and load_draft(ws, draft_id).status == REJECTED  # type: ignore[union-attr]
    only = runner.invoke(app, ["godmode", "drafts", "list", "-p", "acme", "-s", "approved"])
    assert draft_id not in only.output


def test_cli_drafts_errors_and_unsafe_warning(home):
    ws = _ws(home)
    draft = build_draft(_orders(ws), {"method": "DELETE"}, title="drop")
    save_drafts(ws, ws.gateway(), "tester", [draft])
    listed = runner.invoke(app, ["godmode", "drafts", "list", "-p", "acme"])
    assert "DELETE !" in listed.output and "changes server state" in listed.output
    shown = runner.invoke(app, ["godmode", "drafts", "show", draft.id, "-p", "acme"])
    assert "check before sending" in shown.output

    assert runner.invoke(app, ["godmode", "drafts", "list", "-s", "sent"]).exit_code == 2
    assert runner.invoke(app, ["godmode", "drafts", "show", "bad", "-p", "acme"]).exit_code == 2
    missing = runner.invoke(app, ["godmode", "drafts", "show", "DR-0000000000", "-p", "acme"])
    assert missing.exit_code == 2
    moved = runner.invoke(
        app, ["godmode", "drafts", "approve", draft.id, "DR-0000000000", "-p", "acme"]
    )
    assert moved.exit_code == 1 and load_draft(ws, draft.id).status == APPROVED  # type: ignore[union-attr]


def test_cli_drafts_needs_a_workspace(home):
    Workspace.open("a", base=home)
    Workspace.open("b", base=home)
    assert runner.invoke(app, ["godmode", "drafts", "list"]).exit_code == 2


def test_drafts_are_a_paid_feature(home, real_license):
    result = runner.invoke(app, ["godmode", "drafts", "list"])
    assert result.exit_code != 0


# --- bridge ------------------------------------------------------------------------
def test_bridge_hands_out_approved_drafts(bridge):
    ws = bridge.ws
    import_exchanges(ws, parse_burp(sample_burp()))
    assert call(bridge, "GET", "/v1/drafts/next") == (200, {"id": None})

    draft = build_draft(_orders(ws), {"path": "/api/users/77/orders"}, title="idor")
    save_drafts(ws, ws.gateway(), "tester", [draft])
    set_status(ws, ws.gateway(), "operator", draft.id, APPROVED)

    status, body = call(bridge, "GET", "/v1/drafts/next")
    assert status == 200 and body["id"] == draft.id and body["raw"] == draft.raw()
    assert body["unsafe"] is False and body["url"] == draft.url

    assert call(bridge, "POST", "/v1/drafts/ack", {"id": draft.id})[0] == 200
    assert load_draft(ws, draft.id).status == DELIVERED  # type: ignore[union-attr]
    assert bridge.stats.drafts_delivered == 1
    assert call(bridge, "GET", "/v1/drafts/next") == (200, {"id": None})

    assert call(bridge, "POST", "/v1/drafts/ack", {"id": draft.id})[0] == 409
    assert call(bridge, "POST", "/v1/drafts/ack", {"nope": 1})[0] == 400
    assert call(bridge, "POST", "/v1/drafts/ack", {"id": "../x"})[0] == 409
    unauth = call(bridge, "GET", "/v1/drafts/next", headers={"Authorization": "Bearer wrong"})
    assert unauth[0] == 401


@pytest.fixture
def bridge(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    server = BridgeServer(ws, token=TOKEN, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
