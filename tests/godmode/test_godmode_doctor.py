from dataclasses import replace

from huntkit.core.config import Config
from huntkit.godmode import CheckState, has_failures, run_checks
from huntkit.godmode.doctor import (
    check_ai,
    check_core,
    check_java,
    check_license,
    check_policy,
    check_workspace,
)


def _config(provider="ollama", require_approval=True):
    cfg = Config()
    cfg.ai = replace(cfg.ai, provider=provider, require_approval=require_approval)
    return cfg


def test_core_check_passes_on_current_core():
    assert check_core().state is CheckState.OK


def test_core_check_fails_on_old_core():
    check = check_core("0.3.0")
    assert check.state is CheckState.FAIL
    assert "upstream" in check.detail


def test_workspace_existing_writable_dir(tmp_path):
    check = check_workspace(tmp_path)
    assert check.state is CheckState.OK
    assert "will be created" not in check.detail


def test_workspace_missing_dir_under_writable_parent(tmp_path):
    check = check_workspace(tmp_path / "a" / "b")
    assert check.state is CheckState.OK
    assert "will be created" in check.detail


def test_workspace_root_that_is_a_file_fails(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert check_workspace(blocker).state is CheckState.FAIL
    # and a path *under* a file can never be created
    assert check_workspace(blocker / "ws").state is CheckState.FAIL


def test_java_present_and_missing():
    assert check_java(lambda name: "/usr/bin/java").state is CheckState.OK
    missing = check_java(lambda name: None)
    assert missing.state is CheckState.WARN
    assert "burp_bridge" in missing.detail


def test_policy_gateway_absent_is_only_a_note():
    check = check_policy(lambda name: None)
    assert check.state is CheckState.INFO
    assert "ai_agents" in check.detail


def test_policy_gateway_present():
    assert check_policy(lambda name: object()).state is CheckState.OK


def test_ai_local_provider_is_ok():
    check = check_ai(_config("ollama"))
    assert check.state is CheckState.OK
    assert "local" in check.detail


def test_ai_cloud_with_gate_is_ok():
    check = check_ai(_config("claude", require_approval=True))
    assert check.state is CheckState.OK
    assert "approval gate on" in check.detail


def test_ai_cloud_without_gate_warns():
    check = check_ai(_config("openai", require_approval=False))
    assert check.state is CheckState.WARN
    assert "require_approval off" in check.detail


def test_ai_unknown_provider_warns():
    assert check_ai(_config("nonexistent")).state is CheckState.WARN


def test_missing_license_warns_without_failing():
    check = check_license()
    assert check.state is CheckState.WARN
    assert "license activate" in check.detail


def test_run_checks_order_and_no_failures(tmp_path):
    checks = run_checks(
        _config(), base=tmp_path, which=lambda name: None, find_spec=lambda name: None
    )
    assert [c.name for c in checks] == [
        "core version",
        "workspace root",
        "license",
        "ai provider",
        "policy gateway",
        "java runtime",
    ]
    # missing java and policy are warnings/notes, not failures
    assert not has_failures(checks)


def test_run_checks_fails_on_old_core(tmp_path):
    checks = run_checks(_config(), base=tmp_path, core_version="0.1.0")
    assert has_failures(checks)
