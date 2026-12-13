"""Candidate leads: HuntKit's own rules, ranked, handed to the HTTP analyst."""

from __future__ import annotations

import json

from huntkit.core.config import Config
from huntkit.core.workspace import Workspace
from huntkit.godmode.agents import AgentLLM, Budget, run_investigation
from huntkit.godmode.agents.leads import EXCHANGES_PER_LEAD, candidate_leads
from huntkit.godmode.traffic.intel import build_endpoints
from huntkit.godmode.traffic.parse import build_exchange
from huntkit.godmode.traffic.store import import_exchanges

from .test_agents import Scripted

H = "https://api.shop.example"


def _ex(method: str, url: str, status: int = 200, body: str = ""):
    headers = [("Host", url.split("/")[2])]
    if body:
        headers.append(("Content-Type", "application/json"))
    return build_exchange(
        source="har",
        method=method,
        url=url,
        request_headers=headers,
        request_body=body,
        status=status,
        response_headers=[("Content-Type", "application/json")],
        response_body="{}",
    )


def _traffic():
    return [
        _ex("GET", f"{H}/api/users/1042"),
        _ex("GET", f"{H}/api/users/1057"),
        _ex("GET", f"{H}/api/users/1099"),
        _ex("GET", f"{H}/api/products?page=2&limit=20"),
        _ex("GET", f"{H}/api/items?ref=12345"),
        _ex("GET", f"{H}/api/fetch?url=https://cdn.shop.example/a.png"),
        _ex("GET", f"{H}/api/admin/stats", status=403),
        _ex("POST", f"{H}/api/cart", body=json.dumps({"cart_id": "c-1", "note": "hi"})),
        _ex("GET", f"{H}/static/app.js"),
    ]


def test_leads_rank_strong_signals_and_drop_noise():
    traffic = _traffic()
    leads = candidate_leads(build_endpoints(traffic), traffic)
    keys = [lead.endpoint for lead in leads]
    # the best lead of each class first (class order; an id in the path beats a
    # named id in the body), then the second of each class
    assert keys == [
        f"GET {H}/api/users/{{int}}",
        f"GET {H}/api/fetch",
        f"GET {H}/api/admin/stats",
        f"GET {H}/api/items",
        f"POST {H}/api/cart",
    ]
    assert f"GET {H}/api/products" not in keys  # page and limit are counters
    assert f"GET {H}/static/app.js" not in keys  # nothing fired

    cart = leads[-1].to_dict()
    assert set(cart) == {"endpoint", "signals", "exchange_ids"}
    assert "idor: cart_id (json) object identifier" in cart["signals"]
    assert cart["signals"][-1] == "state-changing method POST"
    admin = next(lead for lead in leads if "admin" in lead.endpoint)
    assert admin.signals == ["route: /admin looks sensitive", "access control: answered 403"]
    users = next(lead for lead in leads if "users" in lead.endpoint)
    assert len(users.exchange_ids) == EXCHANGES_PER_LEAD
    assert candidate_leads(build_endpoints(traffic), traffic, limit=2) == leads[:2]


def test_analyst_gets_the_leads_as_input(tmp_path):
    ws = Workspace.open("shop", base=tmp_path)
    ws.set_scope(["*.shop.example"], [])
    import_exchanges(ws, _traffic())
    prov = Scripted({"Role: HTTP analyst": [json.dumps({"final": {"observations": []}})]})
    llm = AgentLLM(prov, Config(), ws.gateway(), Budget(), model="s1")
    inv = run_investigation(ws, llm)
    assert inv.status == "done"
    prompt = prov.prompts[0]
    assert "Judge the candidate leads" in prompt and "label=candidate leads" in prompt
    assert f'"endpoint": "GET {H}/api/users/{{int}}"' in prompt


def test_analyst_without_leads_gets_no_block(tmp_path):
    ws = Workspace.open("shop", base=tmp_path)
    ws.set_scope(["*.shop.example"], [])
    import_exchanges(ws, [_ex("GET", f"{H}/static/app.js")])
    prov = Scripted({"Role: HTTP analyst": [json.dumps({"final": {"observations": []}})]})
    run_investigation(ws, AgentLLM(prov, Config(), ws.gateway(), Budget(), model="s1"))
    assert "candidate leads" not in prov.prompts[0].split("Task:", 1)[1].split("\n", 1)[1]
