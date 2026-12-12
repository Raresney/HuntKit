import json

import pytest
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.core.workspace import Workspace
from huntkit.godmode.traffic.importers import parse_burp, parse_har
from huntkit.godmode.traffic.store import (
    import_exchanges,
    load_endpoints,
    load_exchanges,
)
from huntkit.utils import terminal as term

from .traffic_fixtures import GH_TOKEN, sample_burp, sample_har

runner = CliRunner()


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTKIT_HOME", raising=False)
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(term.console, "_width", 250)
    return tmp_path


def _ws(base):
    ws = Workspace.open("acme", base=base)
    ws.set_scope(["*.acme.com"], [])
    return ws


def test_import_drops_out_of_scope_and_duplicates(tmp_path):
    ws = _ws(tmp_path)
    first = import_exchanges(ws, parse_burp(sample_burp()))
    assert (first.parsed, first.added, first.out_of_scope) == (4, 3, 1)
    assert first.skipped_hosts == ("evil.example",)
    assert first.redactions > 0
    assert first.endpoints == 2

    # only the refused host reaches the audit log, once
    entries = ws.gateway().audit.entries()  # type: ignore[union-attr]
    assert [(e["actor"], e["action"], e["target"], e["allowed"]) for e in entries] == [
        ("traffic", "traffic.store", "evil.example", False)
    ]

    again = import_exchanges(ws, parse_burp(sample_burp()) + parse_har(sample_har()))
    assert again.duplicates == 3 and again.added == 2
    assert len(load_exchanges(ws)) == 5
    assert len(load_endpoints(ws)) == 4

    stored = ws.path("godmode", "traffic", "exchanges.jsonl").read_text()
    assert "hunter2" not in stored and GH_TOKEN not in stored
    inventory = json.loads(ws.path("godmode", "traffic", "endpoints.json").read_text())
    assert {e["template"] for e in inventory} >= {"/api/users/{int}/orders"}


def test_import_order_does_not_change_the_output(tmp_path):
    burp, har = parse_burp(sample_burp()), parse_har(sample_har())
    a = _ws(tmp_path / "a")
    import_exchanges(a, burp)
    import_exchanges(a, har)
    b = _ws(tmp_path / "b")
    import_exchanges(b, list(reversed(har)))
    import_exchanges(b, list(reversed(burp)))
    for name in ("exchanges.jsonl", "endpoints.json"):
        left = a.path("godmode", "traffic", name).read_text()
        right = b.path("godmode", "traffic", name).read_text()
        assert left == right, name


def test_empty_workspace_has_no_traffic(tmp_path):
    ws = _ws(tmp_path)
    assert load_exchanges(ws) == []
    assert load_endpoints(ws) == []


def _write(home, name, text):
    f = home / name
    f.write_text(text, encoding="utf-8")
    return str(f)


def test_cli_import_endpoints_params(home):
    runner.invoke(app, ["init", "acme", "-s", "*.acme.com"])
    burp = _write(home, "items.xml", sample_burp())
    har = _write(home, "shop.har", sample_har())

    result = runner.invoke(app, ["godmode", "traffic", "import", burp])
    assert result.exit_code == 0, result.output
    assert "out of scope (dropped)" in result.stdout
    assert "evil.example" in result.output

    result = runner.invoke(app, ["godmode", "traffic", "import", har, "-p", "acme", "-f", "HAR"])
    assert result.exit_code == 0, result.output

    result = runner.invoke(app, ["godmode", "traffic", "endpoints"])
    assert result.exit_code == 0, result.output
    assert "/api/users/{int}/orders" in result.stdout

    result = runner.invoke(app, ["godmode", "traffic", "endpoints", "--host", "shop.acme.com"])
    assert "/search" in result.stdout and "/api/users" not in result.stdout

    result = runner.invoke(app, ["godmode", "traffic", "endpoints", "-n", "1"])
    assert "showing 1 of 4" in result.stdout

    result = runner.invoke(app, ["godmode", "traffic", "params"])
    assert result.exit_code == 0, result.output
    assert "idor" in result.stdout and "open-redirect" in result.stdout

    result = runner.invoke(app, ["godmode", "traffic", "params", "--hint", "IDOR"])
    assert "idor" in result.stdout and "open-redirect" not in result.stdout

    result = runner.invoke(app, ["godmode", "traffic", "params", "-n", "1"])
    assert "showing 1 of" in result.stdout


def test_cli_empty_and_error_paths(home):
    runner.invoke(app, ["init", "acme", "-s", "*.acme.com"])
    assert "no imported traffic" in runner.invoke(app, ["godmode", "traffic", "endpoints"]).stdout
    assert "no parameter hints" in runner.invoke(app, ["godmode", "traffic", "params"]).stdout

    result = runner.invoke(app, ["godmode", "traffic", "params", "--hint", "rce"])
    assert result.exit_code == 2 and "unknown hint" in result.output

    bad = _write(home, "bad.txt", "hello")
    result = runner.invoke(app, ["godmode", "traffic", "import", bad])
    assert result.exit_code == 2 and "unrecognized" in result.output

    runner.invoke(app, ["init", "other"])
    result = runner.invoke(app, ["godmode", "traffic", "endpoints"])
    assert result.exit_code == 2 and "no workspace selected" in result.output
