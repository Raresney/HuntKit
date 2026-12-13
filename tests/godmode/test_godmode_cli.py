import pytest
from typer.testing import CliRunner

from huntkit import __version__
from huntkit.app import app
from huntkit.godmode import GODMODE_VERSION, doctor
from huntkit.godmode.edition import edition_info
from huntkit.utils import terminal as term

runner = CliRunner()


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolate workspace root and config away from the real home."""
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    # wide console so table cells never wrap mid-phrase in assertions
    monkeypatch.setattr(term.console, "_width", 200)
    return tmp_path


def test_godmode_group_is_mounted_on_the_root_cli():
    result = runner.invoke(app, ["--help"])
    assert "godmode" in result.stdout


def test_godmode_without_subcommand_shows_help():
    result = runner.invoke(app, ["godmode"])
    assert "status" in result.stdout and "doctor" in result.stdout


def test_status_shows_edition_and_catalog(home):
    result = runner.invoke(app, ["godmode", "status"])
    assert result.exit_code == 0, result.stdout
    out = result.stdout
    assert "God Mode" in out
    assert __version__ in out
    assert GODMODE_VERSION in out
    for feature_id in (
        "godmode_core",
        "http_intel",
        "licensing",
        "burp_bridge",
        "ai_agents",
        "evidence_engine",
        "attack_graph",
        "web_dashboard",
    ):
        assert feature_id in out
    assert "9/9" in out


def test_status_warns_on_old_core(home, monkeypatch):
    from huntkit.godmode import cli

    monkeypatch.setattr(cli, "edition_info", lambda: edition_info("0.1.0"))
    result = runner.invoke(app, ["godmode", "status"])
    assert result.exit_code == 0
    assert "older than this edition supports" in result.stdout


def test_doctor_passes_in_a_clean_home(home):
    result = runner.invoke(app, ["godmode", "doctor"])
    assert result.exit_code == 0, result.stdout
    out = result.stdout
    for name in ("core version", "workspace root", "license", "ai provider", "java runtime"):
        assert name in out
    assert "ready" in out


def test_doctor_exits_nonzero_on_a_failed_check(home, monkeypatch):
    from huntkit.godmode import cli

    def failing_checks(config, *, base):
        return [doctor.Check("core version", doctor.CheckState.FAIL, "too old")]

    monkeypatch.setattr(cli, "run_checks", failing_checks)
    result = runner.invoke(app, ["godmode", "doctor"])
    assert result.exit_code == 1
    assert "not ready" in result.output  # errors go to stderr
