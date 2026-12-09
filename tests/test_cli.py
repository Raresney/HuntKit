import pytest
from typer.testing import CliRunner

from huntkit import __version__
from huntkit.app import app

runner = CliRunner()


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolate workspace root and config away from the real home."""
    # an ambient HUNTKIT_HOME would win over the config root — clear it
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "HuntKit" in result.stdout


def test_no_args_shows_help():
    result = runner.invoke(app, [])
    # no_args_is_help exits 0 or 2 depending on typer version; help text present
    assert "recon" in result.stdout and "doctor" in result.stdout


def test_doctor_runs(home):
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "toolchain" in result.stdout
    assert "subfinder" in result.stdout


def test_doctor_reports_workspace_override(home, tmp_path):
    override = tmp_path / "my-ws"
    result = runner.invoke(app, ["-w", str(override), "doctor"])
    assert result.exit_code == 0
    # the --workspace override is reflected, not the default root
    assert "my-ws" in result.stdout


def test_plugins_list(home):
    result = runner.invoke(app, ["plugins", "list"])
    assert result.exit_code == 0
    assert "subfinder" in result.stdout and "nuclei" in result.stdout


def test_plugins_list_filter_category(home):
    result = runner.invoke(app, ["plugins", "list", "--category", "scan"])
    assert result.exit_code == 0
    assert "nuclei" in result.stdout
    assert "subfinder" not in result.stdout


def test_plugins_show(home):
    result = runner.invoke(app, ["plugins", "show", "subfinder"])
    assert result.exit_code == 0
    assert "projectdiscovery" in result.stdout.lower()


def test_plugins_show_unknown(home):
    result = runner.invoke(app, ["plugins", "show", "nope"])
    assert result.exit_code == 2


def test_config_path(home):
    result = runner.invoke(app, ["config", "path"])
    assert result.exit_code == 0
    assert "user" in result.stdout


def test_config_init_and_no_overwrite(home, tmp_path):
    target = tmp_path / "huntkit.yaml"
    result = runner.invoke(app, ["config", "init", "-o", str(target)])
    assert result.exit_code == 0
    assert target.exists()
    # second time without --force refuses
    result2 = runner.invoke(app, ["config", "init", "-o", str(target)])
    assert result2.exit_code == 1


def test_init_creates_workspace(home):
    result = runner.invoke(app, ["init", "acme", "-s", "example.com"])
    assert result.exit_code == 0
    assert (home / "acme" / "scope" / "in_scope.txt").exists()


def test_init_rejects_bad_scope(home):
    result = runner.invoke(app, ["init", "acme", "-s", "not a domain"])
    assert result.exit_code == 2  # error text goes to stderr


def test_recon_rejects_bad_domain(home):
    result = runner.invoke(app, ["recon", "not_a_domain"])
    assert result.exit_code == 2


def test_recon_runs_and_writes_seed(home):
    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    result = runner.invoke(app, ["recon", "example.com", "-p", "acme", "-s", "subs"])
    assert result.exit_code == 0
    assert (home / "acme" / "recon" / "subdomains.txt").read_text().strip() == "example.com"


def test_recon_normalises_url(home):
    result = runner.invoke(app, ["recon", "https://example.com/path", "-p", "acme", "-s", "subs"])
    assert result.exit_code == 0
    # url got normalised to the bare domain in the banner/summary
    assert "example.com" in result.stdout


def test_recon_accepts_cidr_seed(home):
    runner.invoke(app, ["init", "net", "-s", "10.0.0.0/24"])
    result = runner.invoke(app, ["recon", "10.0.0.0/24", "-p", "net"])
    assert result.exit_code == 0
    # the CIDR seeds the resolved set, not the subdomain set
    resolved = (home / "net" / "recon" / "resolved.txt").read_text().strip()
    assert resolved == "10.0.0.0/24"
    # the subdomain phase never ran, so its file was never written
    assert not (home / "net" / "recon" / "subdomains.txt").exists()


def test_recon_rejects_out_of_scope_cidr(home):
    runner.invoke(app, ["init", "net", "-s", "10.0.0.0/24"])
    result = runner.invoke(app, ["recon", "192.168.0.0/24", "-p", "net"])
    assert result.exit_code == 2


def test_recon_warns_on_large_range(home):
    runner.invoke(app, ["init", "big", "-s", "10.0.0.0/8"])
    result = runner.invoke(app, ["recon", "10.0.0.0/8", "-p", "big"])
    assert result.exit_code == 0
    assert "large range" in result.stdout


def test_workspace_list_and_show(home):
    runner.invoke(app, ["init", "acme", "-s", "example.com"])
    listed = runner.invoke(app, ["workspace", "list"])
    assert listed.exit_code == 0
    assert "acme" in listed.stdout
    shown = runner.invoke(app, ["workspace", "show", "acme"])
    assert shown.exit_code == 0
    assert "example.com" in shown.stdout


def test_clean_resets_state(home):
    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    runner.invoke(app, ["recon", "example.com", "-p", "acme", "-s", "subs"])
    result = runner.invoke(app, ["clean", "-p", "acme", "--state"])
    assert result.exit_code == 0
    assert "reset" in result.stdout


def test_verify_command_writes_results(home, monkeypatch):
    from huntkit.verify.client import Probe

    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    (home / "acme" / "recon" / "live.txt").write_text("https://www.example.com\n", encoding="utf-8")
    (home / "acme" / "urls" / "urls.txt").write_text(
        "https://www.example.com/.git/config\n", encoding="utf-8"
    )

    def fake(url, **kwargs):
        if url.endswith("/.git/HEAD"):
            return Probe(url, 200, "ref: refs/heads/main", "text/plain", 20)
        return Probe(url, 404, "", "", 0)

    monkeypatch.setattr("huntkit.verify.run.probe", fake)
    result = runner.invoke(app, ["verify", "-p", "acme"])
    assert result.exit_code == 0
    assert (home / "acme" / "scans" / "verify.json").exists()


def test_recon_runs_verify_by_default(home, monkeypatch):
    calls = []
    monkeypatch.setattr("huntkit.app.main.run_verify", lambda ws, config, **k: calls.append(1) or 0)
    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    result = runner.invoke(app, ["recon", "example.com", "-p", "acme", "-s", "subs"])
    assert result.exit_code == 0
    assert len(calls) == 1


def test_no_verify_flag_skips_verification(home, monkeypatch):
    calls = []
    monkeypatch.setattr("huntkit.app.main.run_verify", lambda ws, config, **k: calls.append(1) or 0)
    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    result = runner.invoke(app, ["recon", "example.com", "-p", "acme", "-s", "subs", "--no-verify"])
    assert result.exit_code == 0
    assert calls == []


def _audit(home, program):
    import json

    path = home / program / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_recon_seed_decision_is_audited(home):
    runner.invoke(app, ["init", "net", "-s", "10.0.0.0/24"])
    assert runner.invoke(app, ["recon", "192.168.0.0/24", "-p", "net"]).exit_code == 2
    (entry,) = _audit(home, "net")
    assert (entry["action"], entry["target"], entry["allowed"]) == (
        "recon.seed",
        "192.168.0.0/24",
        False,
    )
    assert entry["reason"] == "out of scope" and entry["actor"] == "cli"


def test_recon_ip_seed_is_checked_as_a_network(home):
    runner.invoke(app, ["init", "net", "-s", "10.0.0.0/24", "-x", "10.0.0.9"])
    blocked = runner.invoke(app, ["recon", "10.0.0.9", "-p", "net"])
    assert blocked.exit_code == 2
    assert "add it:" in blocked.stdout
    entries = _audit(home, "net")
    assert entries[-1]["target"] == "10.0.0.9/32"


def test_monitor_refuses_out_of_scope_seed(home):
    runner.invoke(app, ["init", "acme", "-s", "*.example.com"])
    result = runner.invoke(app, ["monitor", "other.org", "-p", "acme"])
    assert result.exit_code == 2
    (entry,) = _audit(home, "acme")
    assert (entry["action"], entry["allowed"]) == ("monitor.seed", False)
