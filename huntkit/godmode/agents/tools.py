"""Read-only tools agents may call.

Every tool reads data HuntKit already stored in the workspace (the traffic
endpoint inventory, the redacted exchanges, the scored recon signals) or the
detection checklists of the public playbooks.
None of them sends anything to a target. Each call is still an
``agent.read`` request to the policy gateway, so it is audited and an
engagement file can deny it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ...core.workspace import Workspace
from ...intel import analyze
from ...knowledge.playbooks import get_playbook
from ...policy import ActionRequest, Gateway
from ..actions import AGENT_READ
from ..traffic.intel import Endpoint, hints_for
from ..traffic.store import load_endpoints, load_exchanges
from ..traffic.templating import template_path

MAX_LIST = 50


class ToolError(ValueError):
    """Bad arguments, an unknown tool, or a refused call."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    params: dict[str, type]  # name -> type; every param is optional unless listed in required
    required: tuple[str, ...]
    run: Callable[[Workspace, dict[str, Any]], Any]

    def signature(self) -> str:
        args = ", ".join(
            f"{n}: {t.__name__}{'' if n in self.required else '?'}" for n, t in self.params.items()
        )
        return f"{self.name}({args}): {self.description}"


def endpoint_summary(ep: Endpoint) -> dict[str, Any]:
    hints = sorted({h.hint for p in ep.params.values() for h in hints_for(p)})
    return {
        "key": ep.key,
        "hits": ep.hits,
        "statuses": sorted(ep.statuses),
        "authed": ep.authed,
        "params": sorted(ep.params),
        "hints": hints,
    }


def _list_endpoints(ws: Workspace, args: dict[str, Any]) -> Any:
    hint = args.get("hint")
    limit = max(1, min(int(args.get("limit", MAX_LIST)), MAX_LIST))
    out = [endpoint_summary(ep) for ep in load_endpoints(ws)]
    if hint:
        out = [e for e in out if hint in e["hints"]]
    return out[:limit]


def _find(ws: Workspace, key: str) -> Endpoint:
    for ep in load_endpoints(ws):
        if ep.key == key:
            return ep
    raise ToolError(f"no endpoint with key {key!r}; use list_endpoints for valid keys")


def _get_endpoint(ws: Workspace, args: dict[str, Any]) -> Any:
    return _find(ws, args["key"]).to_dict()


def _get_exchanges(ws: Workspace, args: dict[str, Any]) -> Any:
    ep = _find(ws, args["key"])
    limit = max(1, min(int(args.get("limit", 3)), 5))
    picked = []
    for ex in load_exchanges(ws):
        if (
            ex.method == ep.method
            and ex.origin == ep.origin
            and template_path(ex.path)[0] == ep.template
        ):
            picked.append(
                {
                    "id": ex.id,
                    "url": ex.url,
                    "status": ex.status,
                    "mime": ex.mime,
                    "request_headers": [list(h) for h in ex.request_headers],
                    "request_body": ex.request_body[:2000],
                    "response_headers": [list(h) for h in ex.response_headers],
                    "reflected": list(ex.reflected),
                }
            )
        if len(picked) >= limit:
            break
    return picked


def _list_signals(ws: Workspace, args: dict[str, Any]) -> Any:
    report = analyze(ws)
    limit = max(1, min(int(args.get("limit", MAX_LIST)), MAX_LIST))
    ordered = sorted(report.signals, key=lambda s: (-int(s.severity), s.host, s.id))
    return [
        {
            "id": s.id,
            "title": s.title,
            "severity": s.severity.label,
            "host": s.host,
            "evidence": s.evidence,
            "state": s.state.name.lower(),
        }
        for s in ordered[:limit]
    ]


def _playbook_checks(ws: Workspace, args: dict[str, Any]) -> Any:
    book = get_playbook(str(args["id"]).strip().lower())
    if book is None:
        raise ToolError(f"no playbook {args['id']!r}; the playbook index lists valid ids")
    return {
        "id": book.id,
        "title": book.title,
        "checks": [{"check": i, "text": t} for i, t in enumerate(book.detection, start=1)],
    }


TOOLS: dict[str, Tool] = {
    t.name: t
    for t in (
        Tool(
            "list_endpoints",
            "endpoints seen in captured traffic, optionally only those with a bug-class hint",
            {"hint": str, "limit": int},
            (),
            _list_endpoints,
        ),
        Tool(
            "get_endpoint",
            "full parameter detail for one endpoint key",
            {"key": str},
            ("key",),
            _get_endpoint,
        ),
        Tool(
            "get_exchanges",
            "up to 5 redacted request samples for one endpoint key",
            {"key": str, "limit": int},
            ("key",),
            _get_exchanges,
        ),
        Tool(
            "list_signals",
            "scored recon signals for the program (exposed panels, ports, files)",
            {"limit": int},
            (),
            _list_signals,
        ),
        Tool(
            "playbook_checks",
            "the numbered detection checklist of one playbook",
            {"id": str},
            ("id",),
            _playbook_checks,
        ),
    )
}


def _validate(tool: Tool, args: dict[str, Any]) -> None:
    # small models often send null for an optional argument they do not use
    for name in [n for n, v in args.items() if v is None and n not in tool.required]:
        del args[name]
    unknown = sorted(set(args) - set(tool.params))
    if unknown:
        raise ToolError(f"{tool.name}: unknown argument(s) {', '.join(unknown)}")
    for name in tool.required:
        if name not in args:
            raise ToolError(f"{tool.name}: missing argument {name}")
    for name, value in args.items():
        expected = tool.params[name]
        if isinstance(value, bool) or not isinstance(value, expected):
            raise ToolError(f"{tool.name}: {name} must be {expected.__name__}")


class Toolbox:
    def __init__(self, ws: Workspace, gateway: Gateway, allowed: tuple[str, ...]) -> None:
        self.ws = ws
        self.gateway = gateway
        self.tools = {n: TOOLS[n] for n in allowed}

    def describe(self) -> str:
        return "\n".join("- " + t.signature() for t in self.tools.values())

    def call(self, actor: str, name: str, args: dict[str, Any]) -> str:
        tool = self.tools.get(name)
        if tool is None:
            raise ToolError(f"unknown tool {name!r}; available: {', '.join(self.tools)}")
        args = dict(args)
        _validate(tool, args)
        request = ActionRequest(actor, AGENT_READ, name, {"tool": name, "args": args})
        decision = self.gateway.check(request)
        if not decision.allowed:
            raise ToolError(f"{name} refused by policy: {decision.reason}")
        result = tool.run(self.ws, args)
        self.gateway.report(request, "ok")
        return json.dumps(result, sort_keys=True, default=str)
