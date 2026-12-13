"""G5 planner agent: composing from drafts and playbooks, write guards, runs, CLI."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.godmode.agents.planner import ROOT, compose, playbook_index, run_planner
from huntkit.godmode.agents.roles import PLANNER
from huntkit.godmode.agents.tools import Toolbox, ToolError
from huntkit.godmode.evidence import captures_from_burp
from huntkit.godmode.evidence.model import BASELINE, OBSERVATION, TEST, EvidenceError
from huntkit.godmode.evidence.plan import BASELINE_ACTION, MAX_STEPS, TODO
from huntkit.godmode.evidence.store import (
    add_evidence,
    add_step,
    create_plan,
    load_plan,
    propose_plan,
    record_verdict,
    timeline,
    update_step,
)
from huntkit.knowledge.playbooks import get_playbook

from .test_agents import Scripted, _j, _llm
from .test_evidence import BASE_XML, _finding, _ws, home  # noqa: F401
from .test_plan import _with_draft

runner = CliRunner()
ROLE = "Role: test planner"


def _setup(tmp_path):
    ws = _ws(tmp_path)
    draft = _with_draft(ws)
    finding = _finding(ws, drafts=[draft.id])
    return ws, draft, finding


def _answer(draft_id: str) -> dict:
    return {
        "playbook": "idor",
        "steps": [
            {"title": "Own orders", "kind": "baseline", "expect": "your orders"},
            {"kind": "test", "draft": draft_id, "refute": "403 for another user"},
            {"kind": "observation", "playbook": "idor", "check": 2, "expect": "ids differ"},
        ],
    }


def _script(draft_id: str, tools: bool = False) -> dict[str, list[str]]:
    replies = [_j({"final": _answer(draft_id)})]
    if tools:
        replies[:0] = [
            _j({"tool": "playbook_checks", "args": {"id": "idor"}}),
            _j({"tool": "list_endpoints", "args": {}}),
        ]
    return {ROLE: replies}


# --- compose ---------------------------------------------------------------------
def test_compose_keeps_cited_steps_and_derives_their_actions(tmp_path):
    ws, draft, _ = _setup(tmp_path)
    out = compose(_answer(draft.id), {draft.id: draft})
    assert out.dropped == [] and out.playbook == "idor"
    base, test, check = out.rows
    assert base == {
        "title": "Own orders",
        "kind": BASELINE,
        "action": BASELINE_ACTION,
        "expect": "your orders",
        "refute": "",
    }
    assert test["kind"] == TEST and test["draft"] == draft.id
    assert test["action"] == f"Send draft {draft.id} from Repeater."
    assert test["title"] == draft.title and test["expect"] == "bob's data"
    assert check["playbook"] == "idor" and check["check"] == 1 and "action" not in check
    assert check["title"] == f"{get_playbook('idor').title} check 2"


def test_compose_drops_what_it_cannot_trace(tmp_path):
    ws, draft, _ = _setup(tmp_path)
    steps = [
        "nope",
        {"kind": "exploit"},
        {"kind": "test", "draft": draft.id, "playbook": "idor", "check": 1},
        {"kind": "test", "draft": "DR-0000000000"},
        {"kind": "observation", "playbook": "nope", "check": 1},
        {"kind": "observation", "playbook": "idor", "check": 0},
        {"kind": "observation", "playbook": "idor", "check": True},
        {"kind": "observation", "playbook": "idor", "check": 99},
        {"kind": "test", "title": "free text step", "expect": "x"},
        {"kind": "test", "draft": draft.id},
        {"kind": "test", "draft": draft.id},
        {"kind": "baseline", "playbook": "xss", "check": 1},
        {"kind": "baseline", "title": "first"},
        {"kind": "baseline", "title": "second"},
    ]
    out = compose({"playbook": "not-a-book", "steps": steps}, {draft.id: draft})
    assert out.dropped == [
        "step is not an object",
        "step with unknown kind 'exploit'",
        "step cites a draft not linked to the finding: 'DR-0000000000'",
        "step cites an unknown playbook 'nope'",
        "step cites no check 0 in idor",
        "step cites no check True in idor",
        "step cites no check 99 in idor",
        "step cites no draft and no playbook check",
        "duplicate step for draft " + draft.id,
        "duplicate step for draft " + draft.id,
    ]
    # the step citing both is split into a draft step and a checklist step
    assert [r["kind"] for r in out.rows] == [BASELINE, TEST, TEST, OBSERVATION]
    assert out.rows[1]["draft"] == draft.id and "playbook" not in out.rows[1]
    assert out.rows[2]["playbook"] == "idor" and "draft" not in out.rows[2]
    assert out.rows[0]["title"] == "first"
    assert out.playbook == "idor"  # the named one is unknown; the first cited wins


def test_compose_edge_cases(tmp_path):
    assert compose({"steps": "x"}, {}).dropped == ["final answer has no steps list"]
    bare = compose({"steps": []}, {})
    assert [r["kind"] for r in bare.rows] == [BASELINE] and bare.playbook == ""
    many = [{"kind": "observation", "playbook": "idor", "check": n} for n in range(1, 8)]
    many += [{"kind": "observation", "playbook": "bac", "check": n} for n in range(1, 7)]
    assert len(compose({"steps": many}, {}).rows) == MAX_STEPS


def test_playbook_index_and_checks_tool(tmp_path):
    books = playbook_index()
    assert {b["id"] for b in books} >= {"idor", "ssrf", "xss"}
    assert all(set(b) == {"id", "title", "summary", "checks"} for b in books)
    assert next(b for b in books if b["id"] == "idor")["checks"] == 7

    ws = _ws(tmp_path)
    box = Toolbox(ws, ws.gateway(), PLANNER.tools)
    checks = json.loads(box.call(PLANNER.name, "playbook_checks", {"id": "IDOR"}))
    assert checks["id"] == "idor" and checks["checks"][0]["check"] == 1
    assert set(checks) == {"id", "title", "checks"}  # no probe strings, no bypasses
    with pytest.raises(ToolError, match="no playbook"):
        box.call(PLANNER.name, "playbook_checks", {"id": "nope"})


# --- store guards ------------------------------------------------------------------
def test_only_the_planner_proposes_and_it_cannot_do_more(tmp_path):
    ws, draft, finding = _setup(tmp_path)
    rows = compose(_answer(draft.id), {draft.id: draft}).rows
    with pytest.raises(EvidenceError, match="only the planner"):
        propose_plan(ws, ws.gateway(), "operator", finding.id, rows)
    plan = propose_plan(ws, ws.gateway(), PLANNER.name, finding.id, rows, playbook="idor")
    assert plan.author == PLANNER.name and plan.playbook == "idor"
    assert all(s.status == TODO and not s.evidence for s in plan.steps)

    with pytest.raises(EvidenceError, match="agents cannot change"):
        add_step(ws, ws.gateway(), PLANNER.name, finding.id, title="x", kind=TEST)
    with pytest.raises(EvidenceError, match="agents cannot change"):
        update_step(ws, ws.gateway(), PLANNER.name, finding.id, "S2", status="done")
    with pytest.raises(EvidenceError, match="agents cannot mark"):
        add_evidence(
            ws,
            ws.gateway(),
            PLANNER.name,
            finding.id,
            captures_from_burp(BASE_XML),
            kind=BASELINE,
            step="S1",
        )
    with pytest.raises(EvidenceError):
        record_verdict(ws, ws.gateway(), PLANNER.name, finding.id, "refuted")
    assert load_plan(ws, finding.id) == plan

    entries = [e for e in timeline(ws, finding) if e.get("action") == "plan.write"]
    assert entries and entries[-1]["actor"] == PLANNER.name


def test_operator_plans_record_their_author(tmp_path):
    ws, _, finding = _setup(tmp_path)
    assert create_plan(ws, ws.gateway(), "operator", finding.id).author == "operator"


# --- runs --------------------------------------------------------------------------
def test_run_writes_a_plan_and_records_the_run(tmp_path):
    ws, draft, finding = _setup(tmp_path)
    prov = Scripted(_script(draft.id, tools=True))
    events = []
    run = run_planner(ws, _llm(ws, prov), finding.id, on_event=events.append)
    assert run.status == "done", run.error
    assert run.steps == ["S1", "S2", "S3"] and run.playbook == "idor"
    plan = load_plan(ws, finding.id)
    assert plan is not None and plan.author == PLANNER.name
    assert get_playbook("idor").detection[1] in plan.steps[2].guidance
    assert [e.get("tool") for e in events if e["event"] == "tool"] == [
        "playbook_checks",
        "list_endpoints",
    ]
    first, last = prov.prompts[0], prov.prompts[-1]
    assert '"id": "idor"' in first and "[truncated" not in first
    assert json.dumps(get_playbook("idor").detection[0])[1:-1] in last
    assert not any(json.dumps(p)[1:-1] in last for p in get_playbook("idor").payloads)

    folder = ws.path(*ROOT, run.id)
    result = json.loads((folder / "result.json").read_text("utf-8"))
    assert result["finding"] == finding.id and result["status"] == "done"
    assert (folder / "events.jsonl").is_file()


def test_run_respects_existing_plans(tmp_path):
    ws, draft, finding = _setup(tmp_path)
    create_plan(ws, ws.gateway(), "operator", finding.id)
    prov = Scripted(_script(draft.id))
    with pytest.raises(EvidenceError, match="pass --replace"):
        run_planner(ws, _llm(ws, prov), finding.id)
    assert prov.prompts == []  # refused before any model call

    run = run_planner(ws, _llm(ws, prov), finding.id, replace_existing=True)
    assert run.status == "done" and load_plan(ws, finding.id).author == PLANNER.name

    update_step(ws, ws.gateway(), "operator", finding.id, "S1", status="skipped")
    with pytest.raises(EvidenceError, match="never replaces"):
        run_planner(ws, _llm(ws, prov), finding.id, replace_existing=True)
    with pytest.raises(EvidenceError, match="no finding"):
        run_planner(ws, _llm(ws, prov), "HK-9999")


def test_run_empty_stopped_and_refused(tmp_path):
    ws, draft, finding = _setup(tmp_path)
    junk = {ROLE: [_j({"final": {"steps": [{"kind": "test", "title": "free"}]}})]}
    empty = run_planner(ws, _llm(ws, Scripted(junk)), finding.id)
    assert empty.status == "empty" and load_plan(ws, finding.id) is None
    assert empty.dropped == ["step cites no draft and no playbook check"]

    broken = run_planner(ws, _llm(ws, Scripted({ROLE: ["x", "y"]})), finding.id)
    assert broken.status == "stopped" and "broke the format" in broken.error

    (ws.root / "engagement.yaml").write_text("permissions:\n  deny: ['plan.*']\n", "utf-8")
    refused = run_planner(ws, _llm(ws, Scripted(_script(draft.id))), finding.id)
    assert refused.status == "stopped" and "policy refused" in refused.error
    assert load_plan(ws, finding.id) is None


# --- CLI ---------------------------------------------------------------------------
def _use(monkeypatch, provider):
    monkeypatch.setattr("huntkit.godmode.agents.cli.get_provider", lambda name: provider)


def _plan_cli(*args, **kw):
    return runner.invoke(app, ["godmode", "agents", "plan", *args, "-p", "acme"], **kw)


def test_cli_plan(home, monkeypatch):  # noqa: F811
    ws, draft, finding = _setup(home)
    _use(monkeypatch, Scripted(_script(draft.id)))
    result = _plan_cli(finding.id)
    assert result.exit_code == 0, result.output
    assert f"by {PLANNER.name}" in result.output and "Every step is to do" in result.output
    shown = runner.invoke(app, ["godmode", "evidence", "plan", "show", finding.id, "-p", "acme"])
    assert f"by {PLANNER.name}" in shown.output

    again = _plan_cli(finding.id)
    assert again.exit_code == 2 and "--replace" in again.output
    assert _plan_cli("HK-9999").exit_code == 2


def test_cli_plan_cloud_and_failures(home, monkeypatch):  # noqa: F811
    ws, draft, finding = _setup(home)
    prov = Scripted(_script(draft.id), local=False)
    _use(monkeypatch, prov)
    aborted = _plan_cli(finding.id, input="n\n")
    assert aborted.exit_code == 0 and prov.prompts == [] and "linked drafts" in aborted.output

    _use(monkeypatch, Scripted({ROLE: [_j({"final": {"steps": [{"kind": "test"}]}})]}))
    empty = _plan_cli(finding.id)
    assert empty.exit_code == 1 and "dropped:" in empty.output and "no plan written" in empty.output


def test_planner_is_a_paid_feature(home, real_license):  # noqa: F811
    assert runner.invoke(app, ["godmode", "agents", "plan", "HK-0001"]).exit_code != 0
