"""God Mode registers its gateway actions without touching core levels."""

from __future__ import annotations

from huntkit.godmode import actions
from huntkit.policy import ACTION_RISK, ActionRequest, Gateway, Risk, Scope


def test_traffic_store_is_registered_as_offline():
    assert ACTION_RISK[actions.TRAFFIC_STORE] is Risk.R0
    d = Gateway(Scope.of(["*.acme.com"], [])).check(
        ActionRequest("t", actions.TRAFFIC_STORE, "api.acme.com")
    )
    assert d.allowed and d.risk is Risk.R0


def test_register_is_idempotent():
    actions.register()
    actions.register()
    assert ACTION_RISK[actions.TRAFFIC_STORE] is Risk.R0


def test_godmode_does_not_override_core_actions():
    core = {"verify.probe", "recon.seed", "scan.target", "recon.store"}
    assert not core & set(actions.GODMODE_ACTIONS)
