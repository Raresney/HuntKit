"""engagement.yaml parsing and the permission, rate-limit and max_risk checks."""

from __future__ import annotations

import pytest

from huntkit.core.workspace import Workspace
from huntkit.policy import (
    ActionRequest,
    ApprovalStore,
    Engagement,
    EngagementError,
    Gateway,
    Risk,
    Scope,
    load_engagement,
    parse_engagement,
)

SCOPE = Scope.of(["*.acme.com"], [])
RISKS = {"verify.probe": Risk.R1, "scan.target": Risk.R1, "http.replay": Risk.R2}


def _req(action: str, target: str = "a.acme.com") -> ActionRequest:
    return ActionRequest("t", action, target)


# --- parsing -----------------------------------------------------------------
def test_full_file_parses(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text(
        "authorization: ' H1 acme, invite 2026-11-02 '\n"
        "permissions:\n  allow: ['recon.*', verify.probe]\n  deny: [shots.capture]\n"
        "limits:\n  max_risk: r1\n  per_minute:\n    verify.probe: 60\n",
        encoding="utf-8",
    )
    e = load_engagement(path)
    assert e == Engagement(
        authorization="H1 acme, invite 2026-11-02",
        allow=("recon.*", "verify.probe"),
        deny=("shots.capture",),
        max_risk=Risk.R1,
        per_minute={"verify.probe": 60},
    )


def test_missing_and_empty_files(tmp_path):
    assert load_engagement(tmp_path / "nope.yaml") is None
    empty = tmp_path / "engagement.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_engagement(empty) == Engagement()


def test_unparseable_yaml(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text("permissions: [unclosed\n", encoding="utf-8")
    with pytest.raises(EngagementError, match="cannot read"):
        load_engagement(path)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (["not", "a", "map"], "engagement must be a mapping"),
        ({"autorization": "typo"}, "unknown key in engagement: autorization"),
        ({"authorization": 5}, "authorization must be text"),
        ({"permissions": {"allow": "recon.*"}}, "permissions.allow must be a list"),
        ({"permissions": {"deny": [""]}}, "permissions.deny must be a list"),
        ({"permissions": {"block": []}}, "unknown key in permissions"),
        ({"limits": {"max_risk": "R9"}}, "max_risk must be R0 to R3"),
        ({"limits": {"per_minute": {"verify.probe": 0}}}, "positive whole number"),
        ({"limits": {"per_minute": {"verify.probe": True}}}, "positive whole number"),
        ({"limits": {"per_minute": ["x"]}}, "limits.per_minute must be a mapping"),
        ({"limits": {"burst": 1}}, "unknown key in limits"),
    ],
)
def test_invalid_files_are_rejected(data, message):
    with pytest.raises(EngagementError, match=message):
        parse_engagement(data)


def test_permits_globs_and_deny_wins():
    e = Engagement(allow=("recon.*", "verify.probe"), deny=("recon.store",))
    assert e.permits("recon.seed") and e.permits("verify.probe")
    assert not e.permits("recon.store")
    assert not e.permits("scan.target")
    assert Engagement().permits("anything.at_all")


# --- gateway checks ------------------------------------------------------------
def test_permission_check_runs_after_scope():
    gw = Gateway(SCOPE, risks=RISKS, policy=Engagement(deny=("scan.*",)))
    assert gw.check(_req("scan.target", "evil.org")).reason == "out of scope"
    assert gw.check(_req("scan.target")).reason == "not permitted by engagement"
    assert gw.allows(_req("verify.probe"))


def test_rate_limit_counts_allowed_decisions_in_a_sliding_minute():
    now = [100.0]
    gw = Gateway(
        SCOPE,
        risks=RISKS,
        policy=Engagement(per_minute={"verify.probe": 2}),
        clock=lambda: now[0],
    )
    assert gw.allows(_req("verify.probe"))
    gw.check(_req("verify.probe", "evil.org"))  # refused: does not use the budget
    assert gw.allows(_req("verify.probe"))
    assert gw.check(_req("verify.probe")).reason == "rate limit"
    assert gw.allows(_req("scan.target"))  # other actions are not limited
    now[0] += 60.0
    assert gw.allows(_req("verify.probe"))


def test_max_risk_refuses_even_approved_requests():
    store = ApprovalStore()
    store.grant("http.replay", "a.acme.com", {})
    gw = Gateway(SCOPE, risks=RISKS, approvals=store, policy=Engagement(max_risk=Risk.R1))
    d = gw.check(_req("http.replay"))
    assert (d.allowed, d.reason, d.risk) == (False, "above engagement max_risk R1", Risk.R2)


def test_broken_engagement_refuses_everything():
    gw = Gateway(SCOPE, risks=RISKS, broken="unknown key in limits: burst")
    d = gw.check(_req("verify.probe"))
    assert not d.allowed
    assert d.reason == "invalid engagement file: unknown key in limits: burst"


# --- workspace wiring ----------------------------------------------------------
def test_workspace_gateway_reads_engagement_and_audits_authorization(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    (ws.root / "engagement.yaml").write_text(
        "authorization: H1 acme\npermissions:\n  deny: [shots.capture]\n", encoding="utf-8"
    )
    gw = ws.gateway()
    assert gw.allows(_req("verify.probe"))
    assert gw.check(_req("shots.capture")).reason == "not permitted by engagement"
    entries = gw.audit.entries()  # type: ignore[union-attr]
    assert {e["authorization"] for e in entries} == {"H1 acme"}


def test_workspace_with_invalid_engagement_fails_closed(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    (ws.root / "engagement.yaml").write_text("limits:\n  max_risk: R7\n", encoding="utf-8")
    d = ws.gateway().check(_req("verify.probe"))
    assert not d.allowed and "max_risk must be R0 to R3" in d.reason


def test_workspace_without_engagement_keeps_old_behaviour(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    gw = ws.gateway()
    assert gw.allows(_req("verify.probe", "anything.org"))
    (entry,) = gw.audit.entries()  # type: ignore[union-attr]
    assert entry["authorization"] is None
