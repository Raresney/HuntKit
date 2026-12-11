"""Gateway decisions, approvals, and the audit trail."""

from __future__ import annotations

import pytest

from huntkit.policy import (
    ActionRequest,
    ApprovalStore,
    AuditLog,
    Gateway,
    Risk,
    Scope,
    UnknownAction,
    risk_for,
)

RISKS = {"probe": Risk.R1, "replay": Risk.R2, "wipe": Risk.R3}
SCOPE = Scope.of(["*.example.com"], ["admin.example.com"])


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _gw(tmp_path=None, **kw) -> Gateway:
    audit = AuditLog(tmp_path / "audit.jsonl") if tmp_path is not None else None
    return Gateway(SCOPE, engagement="acme", audit=audit, risks=RISKS, **kw)


def test_scope_is_checked_first():
    d = _gw().check(ActionRequest("t", "unknown-thing", "admin.example.com"))
    assert not d.allowed and d.reason == "out of scope"


def test_unknown_action_is_refused():
    d = _gw().check(ActionRequest("t", "unknown-thing", "a.example.com"))
    assert (d.allowed, d.reason, d.risk) == (False, "unknown action", None)


def test_r1_is_allowed():
    d = _gw().check(ActionRequest("t", "probe", "a.example.com"))
    assert d.allowed and d.risk is Risk.R1 and d.approval_id is None


def test_r3_blocked_unless_enabled():
    req = ActionRequest("t", "wipe", "a.example.com")
    assert _gw().check(req).reason == "destructive actions are disabled"
    assert _gw(allow_destructive=True).check(req).allowed


def test_r2_needs_matching_live_approval():
    clock = Clock()
    store = ApprovalStore(clock=clock)
    gw = _gw(approvals=store)
    req = ActionRequest("agent", "replay", "a.example.com", {"id": 7})
    assert gw.check(req).reason == "needs approval"

    approval = store.grant("replay", "a.example.com", {"id": 7}, ttl=60)
    d = gw.check(req)
    assert d.allowed and d.approval_id == approval.id

    # any change to target or params invalidates the approval
    assert not gw.allows(ActionRequest("agent", "replay", "b.example.com", {"id": 7}))
    assert not gw.allows(ActionRequest("agent", "replay", "a.example.com", {"id": 8}))

    clock.t += 61
    assert gw.check(req).reason == "needs approval"


def test_approval_revoke_and_bad_ttl():
    store = ApprovalStore()
    a = store.grant("replay", "a.example.com", {})
    store.revoke(a.id)
    store.revoke(a.id)  # second revoke is a no-op
    assert _gw(approvals=store).check(ActionRequest("t", "replay", "a.example.com")).reason == (
        "needs approval"
    )
    with pytest.raises(ValueError):
        store.grant("replay", "a.example.com", {}, ttl=0)


def test_audit_records_decisions_and_outcomes_without_params(tmp_path):
    gw = _gw(tmp_path)
    req = ActionRequest("verify", "probe", "a.example.com", {"token": "s3cret"})
    assert gw.allows(req)
    gw.check(ActionRequest("verify", "probe", "evil.org"))
    gw.report(req, "confirmed", "git-exposed")

    entries = AuditLog(tmp_path / "audit.jsonl").entries()
    assert [e["kind"] for e in entries] == ["decision", "decision", "outcome"]
    first, denied, outcome = entries
    assert first["allowed"] and first["risk"] == "R1" and first["engagement"] == "acme"
    assert denied == {**denied, "allowed": False, "reason": "out of scope", "risk": None}
    assert outcome["outcome"] == "confirmed" and outcome["evidence_id"] == "git-exposed"
    assert len(first["params_fp"]) == 64
    assert "s3cret" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


def test_audit_entries_on_missing_file(tmp_path):
    assert AuditLog(tmp_path / "none.jsonl").entries() == []


def test_risk_table_lookup():
    assert risk_for("verify.probe") is Risk.R1
    with pytest.raises(UnknownAction):
        risk_for("nope")


def test_authorizer_decides_each_target_once(tmp_path):
    gw = _gw(tmp_path)
    allowed = gw.authorizer("scan", "probe")
    assert [allowed(h) for h in ("a.example.com", "a.example.com", "evil.org")] == [
        True,
        True,
        False,
    ]
    entries = AuditLog(tmp_path / "audit.jsonl").entries()
    assert [(e["target"], e["allowed"]) for e in entries] == [
        ("a.example.com", True),
        ("evil.org", False),
    ]


def test_authorizer_can_audit_refusals_only(tmp_path):
    allowed = _gw(tmp_path).authorizer("recon", "probe", audit_allowed=False)
    assert allowed("a.example.com") and not allowed("evil.org")
    (entry,) = AuditLog(tmp_path / "audit.jsonl").entries()
    assert entry["target"] == "evil.org"
