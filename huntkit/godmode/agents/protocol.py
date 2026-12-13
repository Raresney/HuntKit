"""The reply format agents use: one JSON object per turn.

A reply is either a tool call::

    {"tool": "get_endpoint", "args": {"key": "GET https://a.acme.com/api/{id}"}}

or the final answer::

    {"final": {...}}

A fenced ```json block is accepted, and so is a bare object with neither key,
read as the final answer. Anything else is a protocol error that the
agent loop reports back to the model once before giving up.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

_FENCE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL)


class ProtocolError(ValueError):
    """The model's reply is not a valid tool call or final answer."""


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Final:
    result: dict[str, Any]


Reply = ToolCall | Final

FORMAT_RULES = (
    "Reply with exactly one JSON object and nothing else. To use a tool: "
    '{"tool": "<name>", "args": {...}}. When you are done: {"final": {...}} '
    "in the shape your instructions give."
)


def parse_reply(text: str) -> Reply:
    raw = text.strip()
    fenced = _FENCE.search(raw)
    if fenced:
        raw = fenced.group(1)
    try:
        data = json.loads(raw)
    except ValueError:
        raise ProtocolError("reply is not a JSON object") from None
    if not isinstance(data, dict):
        raise ProtocolError("reply is not a JSON object")
    if set(data) == {"final"}:
        if not isinstance(data["final"], dict):
            raise ProtocolError('"final" must be an object')
        return Final(data["final"])
    if "tool" not in data and "final" not in data:
        # small models often send the final shape without the wrapper; the
        # role's output checks validate it like any other final answer
        return Final(data)
    if "tool" in data and set(data) <= {"tool", "args"}:
        args = data.get("args", {})
        if not isinstance(data["tool"], str) or not isinstance(args, dict):
            raise ProtocolError('"tool" must be a string and "args" an object')
        return ToolCall(data["tool"], args)
    raise ProtocolError('expected {"tool": ..., "args": ...} or {"final": ...}')
