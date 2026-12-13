"""Architecture guard: network and process access stays in known modules.

Every module that can open a socket or start a process is listed in
``ALLOWED`` together with the reason it is allowed and where its targets are
cleared. A new module that imports one of the primitives fails this test until
someone decides how it goes through the policy gateway and adds it here.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import huntkit

PACKAGE = Path(huntkit.__file__).parent

# Modules (or a module's attribute) that reach the network or spawn processes.
FORBIDDEN_MODULES = {
    "aiohttp",
    "asyncio.subprocess",
    "ftplib",
    "http.client",
    "http.server",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "socketserver",
    "subprocess",
    "telnetlib",
    "urllib.request",
    "urllib3",
}
FORBIDDEN_OS_CALLS = {"system", "popen", "fork", "forkpty"}
FORBIDDEN_OS_PREFIXES = ("spawn", "exec")

# module path (relative to huntkit/) -> why it may touch the network or spawn.
ALLOWED: dict[str, str] = {
    "utils/process.py": (
        "the one subprocess runner; recon targets pass recon.seed, scan and "
        "shots targets pass scan.target / shots.capture before they get here"
    ),
    "verify/client.py": "HTTP probe; verify_signals asks verify.probe per host first",
    "enrich/engine.py": "favicon fetch over enrich_origins, cleared by enrich.probe",
    "enrich/asn.py": "DNS + Team Cymru lookup over enrich_hosts, cleared by enrich.lookup",
    "ai/providers.py": (
        "LLM egress; Advisor clears every send with ai.cloud_send (R2, needs an "
        "approval) or ai.local_send"
    ),
    "notify/webhook.py": "operator-configured webhook, never a program target",
    # God Mode (private repo only)
    "godmode/bridge/server.py": (
        "loopback-only listener for the Burp extension; it receives traffic Burp "
        "already captured and sends nothing to a target"
    ),
    "godmode/agents/local.py": (
        "agent calls to a local Ollama model; AgentLLM clears every one with "
        "ai.local_send before it is made"
    ),
    "godmode/dashboard/server.py": (
        "loopback-only, read-only web view of one workspace; it answers GET "
        "requests from the operator's browser and sends nothing to a target"
    ),
}


def _modules() -> list[Path]:
    return sorted(p for p in PACKAGE.rglob("*.py") if "__pycache__" not in p.parts)


def _rel(path: Path) -> str:
    return path.relative_to(PACKAGE).as_posix()


def _forbidden(name: str) -> bool:
    return any(name == m or name.startswith(m + ".") for m in FORBIDDEN_MODULES)


def _violations(tree: ast.AST) -> list[str]:
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if _forbidden(a.name)]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if _forbidden(node.module):
                found.append(node.module)
            else:
                found += [
                    f"{node.module}.{a.name}"
                    for a in node.names
                    if _forbidden(f"{node.module}.{a.name}")
                ]
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os" and (
                node.attr in FORBIDDEN_OS_CALLS or node.attr.startswith(FORBIDDEN_OS_PREFIXES)
            ):
                found.append(f"os.{node.attr}")
        elif isinstance(node, ast.Call):
            func = node.func
            dynamic = (isinstance(func, ast.Name) and func.id == "__import__") or (
                isinstance(func, ast.Attribute) and func.attr == "import_module"
            )
            if dynamic and node.args and isinstance(node.args[0], ast.Constant):
                arg = node.args[0].value
                if isinstance(arg, str) and _forbidden(arg):
                    found.append(f"dynamic import of {arg}")
    return found


def _scan() -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for path in _modules():
        found = _violations(ast.parse(path.read_text(encoding="utf-8"), str(path)))
        if found:
            hits[_rel(path)] = found
    return hits


def test_network_and_process_access_only_in_allowed_modules():
    unexpected = {mod: found for mod, found in _scan().items() if mod not in ALLOWED}
    assert not unexpected, (
        "these modules reach the network or spawn processes without going through an "
        f"allowed entry point; route them through the policy gateway: {unexpected}"
    )


def test_allowlist_has_no_stale_entries():
    hits = _scan()
    stale = sorted(mod for mod in ALLOWED if mod not in hits)
    assert not stale, f"ALLOWED lists modules that no longer need it: {stale}"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import subprocess", ["subprocess"]),
        ("import urllib.request as r", ["urllib.request"]),
        ("from urllib import request", ["urllib.request"]),
        ("from http.client import HTTPSConnection", ["http.client"]),
        ("from socket import create_connection", ["socket"]),
        ("import os\nos.system('id')", ["os.system"]),
        ("import os\nos.execvp('x', [])", ["os.execvp"]),
        ("__import__('socket')", ["dynamic import of socket"]),
        (
            "import importlib\nimportlib.import_module('subprocess')",
            ["dynamic import of subprocess"],
        ),
        ("import urllib.parse\nfrom os import path\nimport json", []),
        ("from . import socket", []),
    ],
)
def test_scanner_catches_each_form(source, expected):
    assert _violations(ast.parse(source)) == expected
