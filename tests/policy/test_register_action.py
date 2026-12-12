"""Add-on packages extend the risk table without touching existing levels."""

from __future__ import annotations

import pytest

from huntkit.policy import (
    ACTION_RISK,
    UNSCOPED,
    ActionRequest,
    Gateway,
    Risk,
    Scope,
    is_scoped,
    register_action,
)


@pytest.fixture(autouse=True)
def _restore_table():
    saved, saved_unscoped = dict(ACTION_RISK), set(UNSCOPED)
    yield
    ACTION_RISK.clear()
    ACTION_RISK.update(saved)
    UNSCOPED.clear()
    UNSCOPED.update(saved_unscoped)


def test_unscoped_action_skips_scope_only():
    register_action("example.egress", Risk.R1, scoped=False)
    assert not is_scoped("example.egress")
    gw = Gateway(Scope.of(["*.acme.com"], []))
    assert gw.allows(ActionRequest("t", "example.egress", "llm.vendor.example"))
    register_action("example.egress", Risk.R1, scoped=False)  # same again: no-op
    with pytest.raises(ValueError, match="scoped=False"):
        register_action("example.egress", Risk.R1)


def test_cloud_send_still_needs_approval_without_scope():
    gw = Gateway(Scope.of(["*.acme.com"], []))
    d = gw.check(ActionRequest("advisor", "ai.cloud_send", "api.anthropic.com"))
    assert (d.allowed, d.reason) == (False, "needs approval")


def test_registered_action_is_seen_by_existing_gateways():
    gw = Gateway(Scope())
    req = ActionRequest("addon", "example.store", "a.example.com")
    assert gw.check(req).reason == "unknown action"
    register_action("example.store", Risk.R0)
    d = gw.check(req)
    assert d.allowed and d.risk is Risk.R0


def test_same_level_again_is_a_no_op():
    register_action("example.store", Risk.R0)
    register_action("example.store", Risk.R0)
    assert ACTION_RISK["example.store"] is Risk.R0


@pytest.mark.parametrize("action", ["verify.probe", "recon.seed"])
def test_core_levels_cannot_be_changed(action):
    with pytest.raises(ValueError, match="already registered at R1"):
        register_action(action, Risk.R0)
    assert ACTION_RISK[action] is Risk.R1


def test_addon_levels_cannot_be_changed_either():
    register_action("example.replay", Risk.R2)
    with pytest.raises(ValueError):
        register_action("example.replay", Risk.R1)


@pytest.mark.parametrize(
    "name", ["", "store", "Traffic.store", "traffic.", "traffic store", "1x.y"]
)
def test_bad_names_are_rejected(name):
    with pytest.raises(ValueError, match="invalid action name"):
        register_action(name, Risk.R0)


def test_risk_must_be_a_risk():
    with pytest.raises(TypeError):
        register_action("example.store", 0)  # type: ignore[arg-type]
