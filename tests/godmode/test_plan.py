"""G5 test plans: skeleton, playbook steps, editing, linking evidence, CLI."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.godmode.drafts import build_draft, save_drafts
from huntkit.godmode.evidence import captures_from_burp
from huntkit.godmode.evidence.model import BASELINE, OBSERVATION, TEST, EvidenceError
from huntkit.godmode.evidence.plan import DONE, MAX_STEPS, SKIPPED, TODO, Plan, Step, new_plan
from huntkit.godmode.evidence.store import (
    add_evidence,
    add_step,
    assess_finding,
    create_plan,
    load_plan,
    timeline,
    update_step,
)
from huntkit.godmode.traffic.importers import parse_burp
from huntkit.godmode.traffic.store import import_exchanges, load_exchanges
from huntkit.knowledge.playbooks import get_playbook

from .test_evidence import BASE_XML, HOST, TEST_XML, _finding, _ws, home  # noqa: F401
from .traffic_fixtures import sample_burp

runner = CliRunner()


def _with_draft(ws):
    import_exchanges(ws, parse_burp(sample_burp()))
    base = next(e for e in load_exchanges(ws) if "1042" in e.url)
    draft = build_draft(base, {"path": "/api/users/77/orders"}, title="idor", expect="bob's data")
    save_drafts(ws, ws.gateway(), "repeater", [draft])
    return draft


def test_skeleton_plan_without_drafts(tmp_path):
    ws = _ws(tmp_path)
    finding = _finding(ws)
    plan = create_plan(ws, ws.gateway(), "operator", finding.id)
    assert [(s.id, s.kind) for s in plan.steps] == [("S1", BASELINE), ("S2", TEST)]
    assert plan.steps[1].action == "numeric user id"
    assert plan.progress == (0, 2) and not plan.started
    assert load_plan(ws, finding.id) == plan
    assert Plan.from_dict(json.loads(json.dumps(plan.to_dict()))) == plan

    bare = _finding(ws, hypothesis="")
    assert "Describe" in create_plan(ws, ws.gateway(), "operator", bare.id).steps[1].action


def test_plan_takes_drafts_and_playbook_checks(tmp_path):
    ws = _ws(tmp_path)
    draft = _with_draft(ws)
    finding = _finding(ws, drafts=[draft.id, "DR-0000000000"])
    plan = create_plan(ws, ws.gateway(), "operator", finding.id, playbook="idor")
    book = get_playbook("idor")
    assert plan.playbook == "idor"
    assert plan.steps[1].draft == draft.id and plan.steps[1].expect == "bob's data"
    checks = [s for s in plan.steps if s.playbook]
    assert len(checks) == len(book.detection) and checks[0].kind == OBSERVATION
    assert checks[0].action == "" and book.detection[0] in checks[0].guidance
    assert len(plan.steps) == 2 + len(book.detection)

    with pytest.raises(EvidenceError, match="no playbook"):
        create_plan(ws, ws.gateway(), "operator", finding.id, playbook="nope")


def test_plans_are_capped(tmp_path):
    ws = _ws(tmp_path)
    finding = _finding(ws)
    plan = new_plan(finding, [], playbook="idor")
    while len(plan.steps) < MAX_STEPS:
        plan = plan.add(title="extra", kind=TEST, action="", expect="", refute="")
    with pytest.raises(EvidenceError, match="at most"):
        plan.add(title="one more", kind=TEST, action="", expect="", refute="")
    with pytest.raises(EvidenceError, match="unknown kind"):
        new_plan(finding, []).add(title="x", kind="proof", action="", expect="", refute="")


def test_guidance_falls_back_to_nothing():
    assert Step("S1", "t", OBSERVATION, playbook="nope", check=0).guidance == ""
    assert Step("S1", "t", OBSERVATION, playbook="idor", check=99).guidance == ""


def test_editing_steps_and_the_rules(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    gw = ws.gateway()
    with pytest.raises(EvidenceError, match="no plan"):
        update_step(ws, gw, "operator", fid, "S1", status=DONE)
    with pytest.raises(EvidenceError, match="no plan"):
        add_step(ws, gw, "operator", fid, title="x", kind=TEST)
    create_plan(ws, gw, "operator", fid)

    plan = update_step(ws, gw, "operator", fid, "s2", expect="  bob's\n email ", note="ok")
    assert plan.step("S2").expect == "bob's email" and plan.step("S2").status == TODO
    plan = update_step(ws, gw, "operator", fid, "S2", status=SKIPPED)
    assert plan.progress == (1, 2) and plan.started

    with pytest.raises(EvidenceError, match="already has a plan"):
        create_plan(ws, gw, "operator", fid)
    assert create_plan(ws, gw, "operator", fid, replace_started=True).progress == (0, 2)

    plan = add_step(ws, gw, "operator", fid, title="Logged out", kind=TEST, refute="401")
    assert plan.steps[-1].id == "S3" and plan.steps[-1].refute == "401"

    with pytest.raises(EvidenceError, match="unknown status"):
        update_step(ws, gw, "operator", fid, "S1", status="maybe")
    with pytest.raises(EvidenceError, match="no step"):
        update_step(ws, gw, "operator", fid, "S9", status=DONE)
    with pytest.raises(EvidenceError, match="agents cannot"):
        update_step(ws, gw, "repeater", fid, "S1", status=DONE)
    ws.set_scope(["*.other.com"], [])
    with pytest.raises(EvidenceError, match="policy refused"):
        update_step(ws, ws.gateway(), "operator", fid, "S1", status=DONE)


def test_linking_evidence_marks_the_step_done(tmp_path):
    ws = _ws(tmp_path)
    fid = _finding(ws).id
    gw = ws.gateway()

    def add(xml, kind, step):
        return add_evidence(ws, gw, "operator", fid, captures_from_burp(xml), kind=kind, step=step)

    with pytest.raises(EvidenceError, match="no plan"):
        add(BASE_XML, BASELINE, "S1")
    create_plan(ws, gw, "operator", fid)
    with pytest.raises(EvidenceError, match="no step"):
        add(BASE_XML, BASELINE, "S7")
    assert not (ws.path("evidence", fid, "items")).exists()

    first = add(BASE_XML, BASELINE, "S1").added[0]
    assert add(BASE_XML, BASELINE, "S1").duplicates == 1
    second = add(TEST_XML, TEST, "S2").added[0]
    plan = load_plan(ws, fid)
    assert plan.step("S1").evidence == (first.id,) and plan.step("S2").evidence == (second.id,)
    assert plan.progress == (2, 2)
    # the plan is guidance: confidence still comes from the evidence alone
    assert assess_finding(ws, fid)[2].confidence.label == "High"
    outcomes = [e.get("outcome") for e in timeline(ws, load_finding_for(ws, fid))]
    assert "plan created" in outcomes and "step linked" in outcomes


def load_finding_for(ws, fid):
    from huntkit.godmode.evidence import load_finding

    return load_finding(ws, fid)


# --- CLI ---------------------------------------------------------------------------
def _cli(*args):
    return runner.invoke(app, ["godmode", "evidence", *args])


def test_cli_plan_flow(home):  # noqa: F811
    ws = _ws(home)
    draft = _with_draft(ws)
    (home / "base.xml").write_text(BASE_XML, encoding="utf-8")
    (home / "test.xml").write_text(TEST_XML, encoding="utf-8")
    assert _cli("new", "--draft", draft.id).exit_code == 0

    made = _cli("plan", "new", "HK-0001", "--playbook", "idor")
    assert made.exit_code == 0, made.output
    assert "Baseline" in made.output and draft.id in made.output and "check 1" in made.output

    assert _cli("plan", "show", "HK-0001").exit_code == 0
    edited = _cli("plan", "step", "HK-0001", "S2", "--expect", "bob@acme.com shows up")
    assert edited.exit_code == 0 and "S2 todo" in edited.output
    added = _cli("plan", "add", "HK-0001", "-t", "Logged out", "-k", "test", "--refute", "401")
    assert added.exit_code == 0 and "S" in added.output

    # --kind comes from the step when not given
    ok = _cli("add", "HK-0001", "base.xml", "--step", "S1")
    assert ok.exit_code == 0 and "baseline:" in ok.output
    assert _cli("add", "HK-0001", "test.xml", "-s", "S2").exit_code == 0
    shown = _cli("plan", "show", "HK-0001")
    assert "2/" in shown.output
    assert "plan: 2/" in _cli("show", "HK-0001").output

    assert _cli("plan", "new", "HK-0001").exit_code == 2
    assert _cli("plan", "new", "HK-0001", "--replace").exit_code == 0
    assert _cli("plan", "step", "HK-0001", "S1", "--status", "maybe").exit_code == 2
    assert _cli("plan", "add", "HK-0001", "-t", "x", "-k", "proof").exit_code == 2
    assert _cli("plan", "show", "HK-0099").exit_code == 2
    assert _cli("plan", "show", "../x").exit_code == 2
    assert _cli("add", "HK-0001", "base.xml", "--step", "S99").exit_code == 2


def test_cli_plan_show_without_a_plan(home):  # noqa: F811
    ws = _ws(home)
    _finding(ws)
    assert _cli("plan", "show", "HK-0001").exit_code == 2
    assert _cli("add", "HK-0001", "x.xml", "--step", "S1").exit_code != 0


def test_plans_are_a_paid_feature(home, real_license):  # noqa: F811
    assert _cli("plan", "show", "HK-0001").exit_code != 0
