"""G5 evidence: capture and redaction, the store, confidence, verdicts, timeline, CLI."""

from __future__ import annotations

import base64
import json
import re
import threading

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.core.workspace import Workspace
from huntkit.godmode.bridge.server import BridgeServer
from huntkit.godmode.drafts import APPROVED, build_draft, save_drafts, set_status
from huntkit.godmode.drafts.store import mark_delivered
from huntkit.godmode.evidence import (
    BASELINE,
    CONFIRMED,
    OBSERVATION,
    REFUTED,
    TEST,
    Confidence,
    EvidenceError,
    Item,
    Verdict,
    add_evidence,
    assess_finding,
    capture_pair,
    captures_from_burp,
    from_verify_state,
    list_findings,
    load_evidence,
    load_finding,
    load_verdict,
    new_finding,
    record_verdict,
    timeline,
)
from huntkit.godmode.evidence import capture as capture_mod
from huntkit.godmode.evidence import store as evidence_store
from huntkit.godmode.evidence.model import check_indicator
from huntkit.godmode.traffic.importers import parse_burp
from huntkit.godmode.traffic.redact import MASK, scrub_body
from huntkit.godmode.traffic.store import import_exchanges, load_exchanges
from huntkit.intel.signals import VerifyState
from huntkit.policy import AuditLog
from huntkit.utils import terminal as term

from .test_bridge import TOKEN, call
from .traffic_fixtures import GH_TOKEN, burp_doc, burp_item, sample_burp

runner = CliRunner()
HOST = "app.acme.com"


def _ws(tmp_path, name="acme") -> Workspace:
    ws = Workspace.open(name, base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    return ws


def _pair(user: int, email: str, *, host: str = HOST, status: str = "200 OK") -> str:
    request = (
        f"GET /api/users/{user}/orders HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Cookie: sid=s3cr3t-session\r\n"
        "\r\n"
    )
    response = (
        f"HTTP/1.1 {status}\r\n"
        "Content-Type: application/json\r\n"
        "Set-Cookie: sid=fresh-value; Path=/\r\n"
        "\r\n"
        f'{{"id": {user}, "email": "{email}", "access_token": "tok-{user}-abcdef"}}'
    )
    return burp_item(f"https://{host}/api/users/{user}/orders", request, response)


BASE_XML = burp_doc(_pair(1042, "alice@acme.com"))
TEST_XML = burp_doc(_pair(77, "bob@acme.com"))


def _finding(ws, **kw):
    args = {"title": "IDOR on orders", "host": HOST, "hypothesis": "numeric user id"}
    args.update(kw)
    return new_finding(ws, ws.gateway(), "operator", **args)


def _add(ws, fid, xml, kind):
    return add_evidence(ws, ws.gateway(), "operator", fid, captures_from_burp(xml), kind=kind)


def _audit(ws):
    return AuditLog(ws.path("audit.jsonl")).entries()


# --- redaction and capture ---------------------------------------------------------
def test_scrub_body_masks_credential_members_and_inputs():
    body = (
        '{"user": "alice", "access_token": "abc.def", "empty_token": "", '
        f'"note": "key {GH_TOKEN}"}}'
        '<input type="hidden" name="csrf_token" value="zz9">'
        '<input name="q" value="shoes"><input name="session">'
    )
    out = scrub_body(body)
    assert '"user": "alice"' in out and f'"access_token": "{MASK}"' in out
    assert '"empty_token": ""' in out and GH_TOKEN not in out
    assert f'value="{MASK}"' in out and 'value="shoes"' in out
    assert '<input name="session">' in out
    assert scrub_body("") == ""


def test_capture_keeps_a_redacted_response_body():
    cap = captures_from_burp(BASE_XML)[0]
    assert cap.host == HOST and cap.exchange.status == 200
    assert cap.request_text.startswith("GET /api/users/1042/orders HTTP/1.1\n")
    assert "s3cr3t-session" not in cap.request_text and f"sid={MASK}" in cap.request_text
    assert "fresh-value" not in cap.response_text and "alice@acme.com" in cap.response_text
    assert "tok-1042" not in cap.response_text
    assert cap.response_text.startswith("HTTP/1.1 200\n") and cap.redactions >= 3
    assert not cap.truncated


def test_capture_caps_big_bodies_and_handles_missing_responses(monkeypatch):
    monkeypatch.setattr(capture_mod, "MAX_BODY", 10)
    cap = capture_pair(
        "burp", "https://app.acme.com/x?a=1", "POST /x?a=1 HTTP/1.1\r\n\r\n" + "b" * 50, ""
    )
    assert cap.truncated and cap.request_text.endswith(capture_mod.CUT)
    assert cap.request_text.startswith("POST /x?a=1 HTTP/1.1")
    assert cap.response_text == "HTTP/1.1\n\n"


# --- findings ----------------------------------------------------------------------
def test_findings_get_sequential_ids_and_are_scoped(tmp_path):
    ws = _ws(tmp_path)
    first = _finding(ws, title="  IDOR\n on orders ", host="App.Acme.com")
    second = _finding(ws, title="", severity="high")
    assert (first.id, second.id) == ("HK-0001", "HK-0002")
    assert first.title == "IDOR on orders" and first.host == HOST and second.title == "untitled"
    assert load_finding(ws, "HK-0002").severity == "high"
    assert [f.id for f in list_findings(ws)] == ["HK-0001", "HK-0002"]

    with pytest.raises(EvidenceError, match="policy refused"):
        _finding(ws, host="evil.example")
    assert not ws.path("evidence", "HK-0003").exists()
    with pytest.raises(EvidenceError, match="not a host name"):
        _finding(ws, host="https://app.acme.com/x")
    with pytest.raises(EvidenceError, match="unknown severity"):
        _finding(ws, severity="urgent")
    with pytest.raises(EvidenceError, match="no finding"):
        load_finding(ws, "HK-0099")
    with pytest.raises(EvidenceError, match="not a finding id"):
        load_finding(ws, "../x")

    opened = [e for e in _audit(ws) if e["action"] == "finding.create" and e["kind"] == "outcome"]
    assert [e["evidence_id"] for e in opened] == ["HK-0001", "HK-0002"]


def test_list_findings_on_an_empty_workspace(tmp_path):
    assert list_findings(_ws(tmp_path)) == []


# --- evidence items ----------------------------------------------------------------
def test_add_evidence_stores_hashed_files_and_refuses_other_hosts(tmp_path, monkeypatch):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    # Freeze the capture time: the test re-adds an item and compares it to the
    # first copy, so the two stores must stamp the same second.
    monkeypatch.setattr(evidence_store, "_now", lambda: "2026-12-21T00:00:00+00:00")
    assert load_evidence(ws, fid) == []
    other = burp_doc(_pair(5, "x@y.com", host="api.acme.com"), _pair(1042, "alice@acme.com"))
    result = _add(ws, fid, other, BASELINE)
    assert len(result.added) == 1 and "api.acme.com is not the finding's host" in result.refused[0]
    assert _add(ws, fid, BASE_XML, BASELINE).duplicates == 1

    item = result.added[0]
    folder = ws.path("evidence", fid, "items", item.id)
    # a store cut off before item.json is written again, not called a duplicate
    (folder / "item.json").unlink()
    assert len(_add(ws, fid, BASE_XML, BASELINE).added) == 1
    assert sorted(p.name for p in folder.iterdir()) == ["item.json", "request.txt", "response.txt"]
    assert Item.from_dict(json.loads((folder / "item.json").read_text())) == item
    assert item.kind == BASELINE and item.status == 200 and item.source == "burp"
    stored = load_evidence(ws, fid)
    assert [ev.intact for ev in stored] == [True]

    with pytest.raises(EvidenceError, match="unknown kind"):
        _add(ws, fid, TEST_XML, "proof")

    ws.set_scope(["*.other.com"], [])
    refused = _add(ws, fid, TEST_XML, TEST)
    assert not refused.added and "out of scope" in refused.refused[0].lower()


# --- confidence --------------------------------------------------------------------
def test_confidence_climbs_only_with_evidence(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id

    def level():
        return assess_finding(ws, fid)[2]

    assert level().confidence is Confidence.LOW and level().status == "open"
    _add(ws, fid, BASE_XML, BASELINE)
    assert level().confidence is Confidence.MEDIUM
    assert "add a test item" in level().reasons[-1]

    # a test response identical to the baseline proves nothing
    _add(ws, fid, burp_doc(_pair(1042, "alice@acme.com", status="200 OK")), OBSERVATION)
    assert level().confidence is Confidence.MEDIUM

    _add(ws, fid, TEST_XML, TEST)
    assert level().confidence is Confidence.HIGH
    assert "record a confirmed verdict" in level().reasons[-1]

    gw = ws.gateway()
    record_verdict(ws, gw, "operator", fid, CONFIRMED, indicator="nobody@acme.com")
    assert level().confidence is Confidence.HIGH and "not in any test" in level().reasons[-1]
    record_verdict(ws, gw, "operator", fid, CONFIRMED, indicator="@acme.com")
    assert level().confidence is Confidence.HIGH and "also in a baseline" in level().reasons[-1]
    record_verdict(ws, gw, "operator", fid, CONFIRMED, indicator="bob@acme.com", note="other user")
    assert level().confidence is Confidence.CONFIRMED and level().status == "confirmed"
    assert load_verdict(ws, fid) == Verdict(
        CONFIRMED, "operator", load_verdict(ws, fid).at, "bob@acme.com", "other user"
    )

    record_verdict(ws, gw, "operator", fid, REFUTED)
    assert level().status == "refuted" and level().confidence is Confidence.HIGH
    record_verdict(ws, gw, "operator", fid, None)
    assert load_verdict(ws, fid) is None and level().status == "open"


def test_matching_test_and_baseline_stay_medium(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    _add(ws, fid, BASE_XML, BASELINE)
    same = captures_from_burp(BASE_XML)[0]
    # same response, different request, still not a difference
    twin = capture_mod.Capture(same.exchange, same.request_text + "x", same.response_text, 0, False)
    add_evidence(ws, ws.gateway(), "operator", fid, [twin], kind=TEST)
    result = assess_finding(ws, fid)[2]
    assert result.confidence is Confidence.MEDIUM and "match the baseline" in result.reasons[-1]


def test_changed_files_drop_out_of_the_assessment(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    _add(ws, fid, BASE_XML, BASELINE)
    item = _add(ws, fid, TEST_XML, TEST).added[0]
    assert assess_finding(ws, fid)[2].confidence is Confidence.HIGH
    path = ws.path("evidence", fid, "items", item.id, "response.txt")
    path.write_bytes(path.read_bytes().replace(b"bob", b"eve"))
    result = assess_finding(ws, fid)[2]
    assert result.tampered == [item.id] and result.confidence is Confidence.MEDIUM
    assert "files changed after capture" in result.reasons[0]


def test_verify_state_maps_into_confidence():
    assert from_verify_state(VerifyState.UNVERIFIED) is Confidence.LOW
    assert from_verify_state(VerifyState.CONFIRMED) is Confidence.MEDIUM
    assert from_verify_state(VerifyState.DEAD) is None
    assert Confidence.CONFIRMED.label == "Confirmed"


# --- verdicts ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("indicator", "message"),
    [("ab", "3 to 200"), ("a\nb c", "single line"), (f"x {MASK}", "redacted text")],
)
def test_bad_indicators_are_refused(indicator, message):
    with pytest.raises(EvidenceError, match=message):
        check_indicator(indicator)


def test_verdict_rules(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    gw = ws.gateway()
    for actor in ("repeater", "hypothesis", "http-analyst"):
        with pytest.raises(EvidenceError, match="agents cannot"):
            record_verdict(ws, gw, actor, fid, CONFIRMED, indicator="bob@acme.com")
    with pytest.raises(EvidenceError, match="unknown verdict"):
        record_verdict(ws, gw, "operator", fid, "maybe")
    with pytest.raises(EvidenceError, match="only a confirmed"):
        record_verdict(ws, gw, "operator", fid, REFUTED, indicator="bob")
    with pytest.raises(EvidenceError, match="3 to 200"):
        record_verdict(ws, gw, "operator", fid, CONFIRMED)
    ws.set_scope(["*.other.com"], [])
    with pytest.raises(EvidenceError, match="policy refused"):
        record_verdict(ws, ws.gateway(), "operator", fid, REFUTED)
    assert load_verdict(ws, fid) is None


# --- timeline ----------------------------------------------------------------------
def test_timeline_collects_finding_evidence_and_draft_entries(tmp_path):
    ws = _ws(tmp_path)
    import_exchanges(ws, parse_burp(sample_burp()))
    base = next(e for e in load_exchanges(ws) if "1042" in e.url)
    draft = build_draft(base, {"path": "/api/users/77/orders"}, title="idor")
    gw = ws.gateway()
    save_drafts(ws, gw, "repeater", [draft])
    set_status(ws, gw, "operator", draft.id, APPROVED)
    mark_delivered(ws, gw, "burp-bridge", draft.id)
    _finding(ws, title="unrelated")
    finding = _finding(ws, drafts=[draft.id])
    item = _add(ws, finding.id, TEST_XML, TEST).added[0]
    record_verdict(ws, gw, "operator", finding.id, REFUTED)

    entries = timeline(ws, finding)
    actions = [(e["action"], e["kind"]) for e in entries]
    assert ("draft.create", "decision") in actions and ("draft.deliver", "outcome") in actions
    assert ("finding.create", "outcome") in actions and ("evidence.store", "outcome") in actions
    assert ("finding.verdict", "outcome") in actions
    assert all(e.get("evidence_id") != "HK-0001" for e in entries)
    assert any(e.get("evidence_id") == item.id for e in entries)
    assert "params_fp" not in entries[0]
    snapshot = json.loads(ws.path("evidence", finding.id, "timeline.json").read_text())
    assert snapshot == entries


# --- CLI ---------------------------------------------------------------------------
@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(term.console, "_width", 250)
    return tmp_path


def _cli(*args):
    return runner.invoke(app, ["godmode", "evidence", *args])


def test_cli_full_flow(home):
    ws = _ws(home)
    (home / "base.xml").write_text(BASE_XML, encoding="utf-8")
    (home / "test.xml").write_text(TEST_XML, encoding="utf-8")

    crit = _cli("criteria")
    assert crit.exit_code == 0 and "Confirmed" in crit.output

    opened = _cli("new", "--host", HOST, "-t", "IDOR", "--hypothesis", "ids", "-p", "acme")
    assert opened.exit_code == 0, opened.output
    assert "HK-0001 opened for app.acme.com" in opened.output

    added = _cli("add", "HK-0001", "base.xml", "-k", "baseline", "-n", "own orders")
    assert added.exit_code == 0, added.output
    assert "baseline: GET https://app.acme.com/api/users/1042/orders -> 200" in added.output
    again = _cli("add", "HK-0001", "base.xml", "-k", "baseline")
    assert "1 already stored" in again.output
    assert _cli("add", "HK-0001", "test.xml", "-k", "test").exit_code == 0

    weak = _cli("verdict", "HK-0001", "confirmed", "-i", "nobody@acme.com")
    assert weak.exit_code == 0 and "confidence High" in weak.output
    assert "not in any test response" in weak.output
    strong = _cli("verdict", "HK-0001", "confirmed", "-i", "bob@acme.com")
    assert "confidence Confirmed" in strong.output

    listed = _cli("list")
    assert "HK-0001" in listed.output and "Confirmed" in listed.output
    shown = _cli("show", "HK-0001")
    assert (
        shown.exit_code == 0
        and "own orders" in shown.output
        and "confirmed by operator" in shown.output
    )
    assert "bob@acme.com" in shown.output
    tl = _cli("timeline", "HK-0001")
    assert tl.exit_code == 0 and "evidence.store" in tl.output and "finding.verdict" in tl.output
    assert _cli("verify", "HK-0001").exit_code == 0

    item = load_evidence(ws, "HK-0001")[0].item
    (ws.path("evidence", "HK-0001", "items", item.id, "request.txt")).write_text("changed")
    bad = _cli("verify", "HK-0001")
    assert bad.exit_code == 1 and item.id in bad.output
    assert "!" in _cli("list").output
    assert _cli("verdict", "HK-0001", "clear").exit_code == 0


def test_cli_new_from_a_draft_and_errors(home):
    ws = _ws(home)
    import_exchanges(ws, parse_burp(sample_burp()))
    base = next(e for e in load_exchanges(ws) if "1042" in e.url)
    draft = build_draft(base, {"path": "/api/users/77/orders"}, title="idor", hypothesis="h1")
    save_drafts(ws, ws.gateway(), "repeater", [draft])

    made = _cli("new", "--draft", draft.id)
    assert made.exit_code == 0, made.output
    finding = load_finding(ws, "HK-0001")
    assert (finding.host, finding.title, finding.drafts) == (HOST, "idor", (draft.id,))

    assert _cli("new", "-t", "x").exit_code == 2
    assert _cli("new", "--draft", "DR-0000000000").exit_code == 2
    assert _cli("new", "--draft", "nope").exit_code == 2
    assert _cli("new", "--host", "evil.example").exit_code == 2
    (home / "junk.xml").write_text("not xml", encoding="utf-8")
    assert _cli("add", "HK-0001", "junk.xml").exit_code == 2
    (home / "empty.xml").write_text(burp_doc(), encoding="utf-8")
    assert "no items" in _cli("add", "HK-0001", "empty.xml").output
    (home / "other.xml").write_text(
        burp_doc(_pair(1, "a@b.c", host="x.acme.com")), encoding="utf-8"
    )
    assert _cli("add", "HK-0001", "other.xml").exit_code == 1
    for cmd in ("show", "timeline", "verify"):
        assert _cli(cmd, "HK-0042").exit_code == 2
    assert _cli("verdict", "HK-0001", "confirmed").exit_code == 2


def test_cli_needs_a_workspace(home):
    Workspace.open("one", base=home)
    Workspace.open("two", base=home)
    assert _cli("list").exit_code == 2


def test_evidence_is_a_paid_feature(home, real_license):
    assert _cli("list").exit_code != 0


def test_counted_input_redaction_and_store_edge_cases(tmp_path, monkeypatch):
    from huntkit.godmode.evidence import store as store_mod
    from huntkit.godmode.traffic.redact import Counter

    counter = Counter()
    scrub_body('<input name="csrf" value="v1">', counter)
    assert counter.count == 1

    ws = _ws(tmp_path)
    fid = _finding(ws).id
    stray = ws.path("evidence", fid, "items", "EV-junk")
    stray.mkdir(parents=True)
    (stray / "item.json").write_text("{}", encoding="utf-8")
    assert load_evidence(ws, fid) == []

    # a folder taken between the scan and the mkdir: try the next number
    monkeypatch.setattr(store_mod, "FINDING_ID", re.compile("^$"))
    assert store_mod._allocate(ws)[0] == "HK-0002"


# --- bridge ------------------------------------------------------------------------
def _serve(ws, **kw):
    server = BridgeServer(ws, token=TOKEN, port=0, max_items=3, **kw)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def served(tmp_path):
    server = _serve(_ws(tmp_path))
    yield server
    server.shutdown()
    server.server_close()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _item(user: int, email: str, host: str = HOST) -> dict:
    return {
        "url": f"https://{host}/api/users/{user}/orders",
        "method": "GET",
        "request": _b64(
            f"GET /api/users/{user}/orders HTTP/1.1\r\nHost: {host}\r\n"
            "Cookie: sid=live-session-value\r\n\r\n"
        ),
        "response": _b64(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
            f'{{"email": "{email}", "session_token": "zz-{user}"}}'
        ),
        "status": 200,
    }


def test_bridge_lists_findings_and_stores_evidence(served):
    ws = served.ws
    assert call(served, "GET", "/v1/findings") == (200, {"count": 0, "findings": ""})
    fid = _finding(ws).id
    refuted = _finding(ws, title="dead end").id
    record_verdict(ws, ws.gateway(), "operator", refuted, REFUTED)
    status, body = call(served, "GET", "/v1/findings")
    assert status == 200 and body == {
        "count": 1,
        "findings": f"{fid}\t{HOST}\tLow\tIDOR on orders",
    }

    doc = {
        "finding": fid,
        "kind": "baseline",
        "note": "mine",
        "items": [_item(1042, "alice@acme.com")],
    }
    status, body = call(served, "POST", "/v1/evidence", doc)
    assert status == 200, body
    assert (body["added"], body["duplicates"], body["refused"]) == (1, 0, 0)
    assert body["confidence"] == "Medium" and body["ids"].startswith("EV-")
    assert call(served, "POST", "/v1/evidence", doc)[1]["duplicates"] == 1

    test = {
        "finding": fid,
        "kind": "test",
        "items": [_item(77, "bob@acme.com"), _item(1, "x@y.z", host="api.acme.com")],
    }
    status, body = call(served, "POST", "/v1/evidence", test)
    assert (body["added"], body["refused"], body["confidence"]) == (1, 1, "High")
    assert "api.acme.com is not the finding's host" in body["errors"]

    stored = load_evidence(ws, fid)
    assert {ev.item.source for ev in stored} == {"burp-live"}
    assert stored[0].item.note == "mine"
    text = b"".join(ev.request + ev.response for ev in stored)
    assert b"live-session-value" not in text and b"zz-77" not in text and b"bob@acme.com" in text
    assert served.stats.evidence_stored == 2
    actors = {e["actor"] for e in _audit(ws) if e["action"] == "evidence.store"}
    assert actors == {"burp-bridge"}


@pytest.mark.parametrize(
    ("doc", "code", "message"),
    [
        ([], 400, "expected"),
        ({"finding": 1, "kind": "test", "items": []}, 400, "must be strings"),
        ({"finding": "HK-0001", "kind": "test", "note": 3, "items": []}, 400, "note"),
        ({"finding": "HK-0001", "kind": "test", "items": []}, 400, "non-empty"),
        ({"finding": "HK-0001", "kind": "test", "items": [{}] * 4}, 400, "over 3"),
        ({"finding": "HK-0001", "kind": "test", "items": [{"url": "x"}]}, 400, "item 0"),
        ({"finding": "HK-0042", "kind": "test", "items": [_item(1, "a@b.c")]}, 409, "no finding"),
        ({"finding": "../x", "kind": "test", "items": [_item(1, "a@b.c")]}, 409, "not a finding"),
        (
            {"finding": "HK-0001", "kind": "proof", "items": [_item(1, "a@b.c")]},
            409,
            "unknown kind",
        ),
    ],
)
def test_bridge_refuses_bad_evidence(served, doc, code, message):
    _finding(served.ws)
    status, body = call(served, "POST", "/v1/evidence", doc)
    assert status == code and message in body["error"]


def test_bridge_evidence_needs_the_license_feature(tmp_path):
    server = _serve(_ws(tmp_path), evidence=False)
    try:
        assert call(server, "GET", "/v1/findings")[0] == 403
        status, body = call(server, "POST", "/v1/evidence", {"finding": "HK-0001"})
        assert status == 403 and "evidence_engine" in body["error"]
    finally:
        server.shutdown()
        server.server_close()
