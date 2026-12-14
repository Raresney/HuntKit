"""Workspace data handed to an agent up front.

On a local model every reply re-reads the whole conversation, so each tool
call makes the next reply slower. The hypothesis writer and the Repeater
drafter need the same few things every time (the endpoints the analyst named,
one captured request per endpoint), so the orchestrator puts those in the
prompt and these agents answer in one reply, without tools.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from ..traffic.intel import Endpoint
from ..traffic.model import Exchange
from ..traffic.templating import template_path
from .tools import endpoint_summary

HEADER_VALUE = 120
REQUEST_BODY = 800
MAX_BASES = 10


def endpoint_key(ex: Exchange) -> str:
    return f"{ex.method} {ex.origin}{template_path(ex.path)[0]}"


def endpoint_lines(endpoints: Iterable[Endpoint], keys: Iterable[str]) -> str:
    """One JSON summary per named endpoint, in the order they were named."""
    by_key = {ep.key: ep for ep in endpoints}
    lines: list[str] = []
    seen: set[str] = set()
    for key in keys:
        if key in by_key and key not in seen:
            seen.add(key)
            lines.append(json.dumps(endpoint_summary(by_key[key]), sort_keys=True))
    return "\n".join(lines)


def exchange_sample(ex: Exchange) -> dict[str, Any]:
    """The request side of one stored exchange, trimmed for a prompt."""
    return {
        "id": ex.id,
        "method": ex.method,
        "url": ex.url,
        "status": ex.status,
        "request_headers": [[name, value[:HEADER_VALUE]] for name, value in ex.request_headers],
        "request_body": ex.request_body[:REQUEST_BODY],
    }


def base_exchanges(
    hypotheses: Iterable[Mapping[str, Any]],
    observations: Iterable[Mapping[str, Any]],
    exchanges: Mapping[str, Exchange],
    limit: int = MAX_BASES,
) -> dict[str, str]:
    """One captured request per hypothesis endpoint, keyed by a data-block label.

    The exchange the analyst cited for that endpoint comes first; otherwise the
    first stored one. An endpoint with no stored exchange gets no block.
    """
    cited: dict[str, list[str]] = {}
    for obs in observations:
        cited.setdefault(str(obs.get("endpoint", "")), []).extend(obs.get("exchange_ids") or [])
    stored: dict[str, Exchange] = {}
    for ex in sorted(exchanges.values(), key=lambda e: e.id):
        stored.setdefault(endpoint_key(ex), ex)

    blocks: dict[str, str] = {}
    done: set[str] = set()
    for hyp in hypotheses:
        key = str(hyp.get("endpoint", ""))
        if key in done or len(blocks) >= limit:
            continue
        done.add(key)
        pick = next((exchanges[i] for i in cited.get(key, []) if i in exchanges), None)
        pick = pick or stored.get(key)
        if pick is not None:
            blocks[f"base exchange {pick.id}"] = json.dumps(exchange_sample(pick), indent=1)
    return blocks
