"""Data the orchestrator hands the hypothesis writer and the drafter up front."""

from __future__ import annotations

import json

import pytest

from huntkit.godmode.agents import run_investigation
from huntkit.godmode.agents.agent import NO_TOOLS, AgentFailed, AgentSpec, run_agent
from huntkit.godmode.agents.context import (
    HEADER_VALUE,
    REQUEST_BODY,
    base_exchanges,
    endpoint_key,
    endpoint_lines,
)
from huntkit.godmode.agents.tools import Toolbox
from huntkit.godmode.traffic.intel import build_endpoints
from huntkit.godmode.traffic.parse import build_exchange

from .test_agents import Scripted, _llm, _ws
from .test_drafts import _draft_scripts

H = "https://api.shop.example"


def _ex(method: str, url: str, *, body: str = "", token: str = "t"):
    return build_exchange(
        source="har",
        method=method,
        url=url,
        request_headers=[("Host", url.split("/")[2]), ("X-Trace", token)],
        request_body=body,
        status=200,
        response_headers=[],
        response_body="",
    )


def test_endpoint_lines_follow_the_named_order_once_each():
    traffic = [_ex("GET", f"{H}/api/users/7"), _ex("GET", f"{H}/api/fetch?url=x")]
    eps = build_endpoints(traffic)
    users, fetch = f"GET {H}/api/users/{{int}}", f"GET {H}/api/fetch"
    lines = endpoint_lines(eps, [fetch, "GET https://nope/", users, fetch]).splitlines()
    assert [json.loads(line)["key"] for line in lines] == [fetch, users]
    assert json.loads(lines[0])["params"] == ["url"] and "ssrf" in json.loads(lines[0])["hints"]


def test_base_exchanges_prefer_the_cited_request_and_trim_it():
    a = _ex("GET", f"{H}/api/users/7", token="x" * 500)
    b = _ex("GET", f"{H}/api/users/8")
    c = _ex("POST", f"{H}/api/cart", body="y" * 5000)
    exchanges = {e.id: e for e in (a, b, c)}
    users, cart = endpoint_key(a), endpoint_key(c)
    assert users == f"GET {H}/api/users/{{int}}"
    cited = max(a, b, key=lambda e: e.id)  # by default the lowest id would be picked
    hyps = [{"endpoint": users}, {"endpoint": users}, {"endpoint": cart}, {"endpoint": "GET x"}]
    obs = [{"endpoint": users, "exchange_ids": ["gone", cited.id]}]

    blocks = base_exchanges(hyps, obs, exchanges)
    assert list(blocks) == [f"base exchange {cited.id}", f"base exchange {c.id}"]
    sample = json.loads(blocks[f"base exchange {c.id}"])
    assert sample["method"] == "POST" and len(sample["request_body"]) == REQUEST_BODY
    trace = json.loads(blocks[f"base exchange {cited.id}"])["request_headers"][1]
    assert trace[0] == "X-Trace" and len(trace[1]) <= HEADER_VALUE
    # no observation for the cart: the first stored request stands in
    assert list(base_exchanges(hyps[2:], [], exchanges)) == [f"base exchange {c.id}"]
    assert len(base_exchanges(hyps, obs, exchanges, limit=1)) == 1


SPEC = AgentSpec(name="quiet", instructions="Role: quiet", tools=())


def test_an_agent_without_tools_answers_in_one_reply(tmp_path):
    ws = _ws(tmp_path)
    box = Toolbox(ws, ws.gateway(), ())
    prov = Scripted({"Role: quiet": [json.dumps({"tool": "list_endpoints"}), '{"final": {}}']})
    events: list[dict] = []
    assert run_agent(SPEC, "t", {}, _llm(ws, prov), box, on_event=events.append) == {}
    assert [e["event"] for e in events] == ["tool_error", "final"]
    assert all(isinstance(e["secs"], float) for e in events)
    assert prov.prompts[0].endswith("Give your final answer now.")
    assert "unknown tool" in prov.prompts[1]

    stubborn = Scripted({"Role: quiet": [json.dumps({"tool": "list_endpoints"})] * 3})
    with pytest.raises(AgentFailed, match="after 2 steps"):
        run_agent(SPEC, "t", {}, _llm(ws, stubborn), box)


def test_investigation_hands_summaries_and_requests_to_the_later_agents(tmp_path):
    ws = _ws(tmp_path)
    prov = Scripted(_draft_scripts(ws))
    systems: list[str] = []
    complete = prov.complete

    def spy(system, prompt, **kw):
        systems.append(system)
        return complete(system, prompt, **kw)

    prov.complete = spy  # type: ignore[method-assign]
    inv = run_investigation(ws, _llm(ws, prov), drafts=True)
    assert inv.status == "done" and len(inv.drafts) == 1

    pairs = list(zip(systems, prov.prompts, strict=True))
    hyp = next(p for s, p in pairs if "hypothesis writer" in s)
    assert "label=endpoint summaries" in hyp and '"hints"' in hyp
    draft_prompt = next(p for s, p in pairs if "Repeater drafter" in s)
    cited = inv.observations[0]["exchange_ids"][0]
    assert f"label=base exchange {cited}" in draft_prompt
    assert all(NO_TOOLS in s for s in systems if "HTTP analyst" not in s)
