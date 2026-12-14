"""One agent: a role, a set of read-only tools, and a bounded reply loop."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .llm import AgentLLM
from .protocol import FORMAT_RULES, Final, ProtocolError, parse_reply
from .tools import Toolbox, ToolError
from .untrusted import new_nonce, quote, rules

BASE_RULES = (
    "You are part of HuntKit God Mode, assisting an operator on an AUTHORISED "
    "bug-bounty or penetration-testing engagement. You can only read data the "
    "operator already collected; you cannot send requests to the target. Base "
    "every claim on data you read with a tool and cite it. Do not invent "
    "endpoints, parameters or exchange ids."
)

MAX_STEPS = 8
NO_TOOL_STEPS = 2  # one answer, and one retry if it breaks the format
REPLY_SNIPPET = 300
NO_TOOLS = (
    "You have no tools for this task: everything you need is in the data blocks. "
    'Reply with {"final": {...}} straight away.'
)

Event = Callable[[dict[str, Any]], None]


class AgentFailed(RuntimeError):
    """The agent did not produce a final answer within its steps."""


@dataclass(frozen=True)
class AgentSpec:
    name: str
    instructions: str
    tools: tuple[str, ...]


def _system(spec: AgentSpec, toolbox: Toolbox, nonce: str) -> str:
    return "\n\n".join(
        [
            BASE_RULES,
            rules(nonce),
            spec.instructions,
            "Tools:\n" + toolbox.describe() if toolbox.tools else NO_TOOLS,
            FORMAT_RULES,
        ]
    )


def _turn_note(step: int, max_steps: int, tools: bool = True) -> str:
    """Tell the model how many replies it has left, and to answer on the last one."""
    left = max_steps - step
    if not tools:
        return "Give your final answer now."
    if left == 0:
        return "This is your last reply. Tools are no longer available: give your final answer now."
    if left <= 2:
        return f"Replies left after this one: {left}. Move to your final answer soon."
    return f"Replies left after this one: {left}."


def run_agent(
    spec: AgentSpec,
    task: str,
    inputs: dict[str, str],
    llm: AgentLLM,
    toolbox: Toolbox,
    *,
    on_event: Event | None = None,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any]:
    """Run the loop until the model returns a final answer; return it."""
    emit = on_event or (lambda _e: None)
    nonce = new_nonce()
    system = _system(spec, toolbox, nonce)
    history: list[str] = [f"Task: {task}"]
    history += [quote(label, text, nonce) for label, text in inputs.items()]
    protocol_strikes = 0
    has_tools = bool(toolbox.tools)
    if not has_tools:
        max_steps = min(max_steps, NO_TOOL_STEPS)

    for step in range(1, max_steps + 1):
        note = _turn_note(step, max_steps, has_tools)
        started = time.monotonic()
        reply = llm.complete(spec.name, system, "\n\n".join(history + [note]))
        secs = round(time.monotonic() - started, 1)
        try:
            parsed = parse_reply(reply)
        except ProtocolError as exc:
            protocol_strikes += 1
            emit(
                {
                    "agent": spec.name,
                    "step": step,
                    "event": "protocol_error",
                    "secs": secs,
                    "error": str(exc),
                    "reply": reply[:REPLY_SNIPPET],
                }
            )
            if protocol_strikes > 1:
                raise AgentFailed(f"{spec.name}: two replies in a row broke the format") from exc
            history.append(f"Your last reply was rejected: {exc}. {FORMAT_RULES}")
            continue
        protocol_strikes = 0

        if isinstance(parsed, Final):
            emit({"agent": spec.name, "step": step, "event": "final", "secs": secs})
            return parsed.result

        call = json.dumps({"tool": parsed.tool, "args": parsed.args}, sort_keys=True)
        try:
            result = toolbox.call(spec.name, parsed.tool, parsed.args)
            emit(
                {
                    "agent": spec.name,
                    "step": step,
                    "event": "tool",
                    "tool": parsed.tool,
                    "secs": secs,
                }
            )
        except ToolError as exc:
            result = json.dumps({"error": str(exc)})
            emit(
                {
                    "agent": spec.name,
                    "step": step,
                    "event": "tool_error",
                    "error": str(exc),
                    "secs": secs,
                }
            )
        history.append(f"You called: {call}")
        history.append(quote(f"result of {parsed.tool}", result, nonce))

    raise AgentFailed(f"{spec.name}: no final answer after {max_steps} steps")
