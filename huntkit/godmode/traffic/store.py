"""Workspace storage for imported traffic.

Layout under the program workspace::

    godmode/traffic/exchanges.jsonl   one redacted Exchange per line
    godmode/traffic/endpoints.json    the endpoint inventory, rebuilt on import
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ...core.workspace import Workspace
from ...utils import filesystem as fs
from ..actions import TRAFFIC_STORE
from .intel import Endpoint, build_endpoints
from .model import Exchange

EXCHANGES = ("godmode", "traffic", "exchanges.jsonl")
ENDPOINTS = ("godmode", "traffic", "endpoints.json")


@dataclass(frozen=True)
class ImportResult:
    parsed: int
    added: int
    duplicates: int
    out_of_scope: int
    redactions: int
    endpoints: int
    skipped_hosts: tuple[str, ...]


def _path(ws: Workspace, parts: tuple[str, ...]) -> Path:
    return ws.path(*parts)


def load_exchanges(ws: Workspace) -> list[Exchange]:
    path = _path(ws, EXCHANGES)
    out: list[Exchange] = []
    for line in fs.read_text(path).splitlines():
        line = line.strip()
        if line:
            out.append(Exchange.from_dict(json.loads(line)))
    return out


def save_exchanges(ws: Workspace, exchanges: Iterable[Exchange]) -> None:
    path = _path(ws, EXCHANGES)
    fs.ensure_dir(path.parent)
    ordered = sorted(exchanges, key=lambda e: e.id)
    body = "".join(json.dumps(ex.to_dict(), sort_keys=True) + "\n" for ex in ordered)
    fs.write_text(path, body)


def save_endpoints(ws: Workspace, endpoints: list[Endpoint]) -> None:
    path = _path(ws, ENDPOINTS)
    fs.ensure_dir(path.parent)
    fs.write_text(path, json.dumps([e.to_dict() for e in endpoints], indent=2) + "\n")


def import_exchanges(
    ws: Workspace, incoming: Iterable[Exchange], *, actor: str = "traffic"
) -> ImportResult:
    """Merge new exchanges into the workspace, dropping out-of-scope hosts.

    Each host is cleared by the policy gateway (``traffic.store``, R0), so
    traffic for a host the program does not cover is never stored. Only the
    refused hosts reach the audit log; the kept ones are in the exchange file.
    """
    allowed = ws.gateway().authorizer(actor, TRAFFIC_STORE, audit_allowed=False)
    existing = load_exchanges(ws)
    known = {ex.id for ex in existing}
    added: list[Exchange] = []
    parsed = duplicates = out_of_scope = redactions = 0
    skipped: set[str] = set()
    for ex in incoming:
        parsed += 1
        if not allowed(ex.host):
            out_of_scope += 1
            skipped.add(ex.host)
            continue
        if ex.id in known:
            duplicates += 1
            continue
        known.add(ex.id)
        added.append(ex)
        redactions += ex.redactions

    merged = existing + added
    save_exchanges(ws, merged)
    endpoints = build_endpoints(merged)
    save_endpoints(ws, endpoints)
    return ImportResult(
        parsed=parsed,
        added=len(added),
        duplicates=duplicates,
        out_of_scope=out_of_scope,
        redactions=redactions,
        endpoints=len(endpoints),
        skipped_hosts=tuple(sorted(skipped)),
    )


def load_endpoints(ws: Workspace) -> list[Endpoint]:
    """Rebuild the inventory from the stored exchanges (the source of truth)."""
    return build_endpoints(load_exchanges(ws))
