"""Agent calls to a local Ollama model: streaming, JSON format, context size, failures."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from huntkit.ai.providers import OllamaProvider, ProviderError
from huntkit.core.config import Config
from huntkit.core.workspace import Workspace
from huntkit.godmode.agents import AgentLLM, Budget, local, run_investigation
from huntkit.godmode.agents.llm import ModelCallFailed
from huntkit.godmode.traffic.importers import parse_burp
from huntkit.godmode.traffic.store import import_exchanges

from .traffic_fixtures import sample_burp


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _stream(*chunks: dict) -> _Resp:
    return _Resp(b"".join(json.dumps(c).encode() + b"\n" for c in chunks))


@pytest.fixture
def sent(monkeypatch):
    calls: list[dict] = []
    replies: list = []

    def fake(req, timeout):
        calls.append({"url": req.full_url, "body": json.loads(req.data), "timeout": timeout})
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(local.urllib.request, "urlopen", fake)
    return calls, replies


def test_streams_json_with_a_large_context(sent):
    calls, replies = sent
    replies.append(
        _stream(
            {"message": {"content": '{"fi'}, "done": False},
            {},
            {"message": {"content": 'nal": {}}'}, "done": True},
            {"message": {"content": "ignored after done"}},
        )
    )
    assert local.ollama_chat(Config(), "qwen", "sys", "hi", num_ctx=8192) == '{"final": {}}'
    body = calls[0]["body"]
    assert calls[0]["url"] == "http://127.0.0.1:11434/api/chat"
    assert body["stream"] is True and body["format"] == "json"
    assert body["options"]["num_ctx"] == 8192
    assert body["options"]["num_predict"] == local.NUM_PREDICT
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert calls[0]["timeout"] == local.CHUNK_TIMEOUT


def test_refuses_a_non_http_endpoint():
    config = Config()
    config.ai.endpoint = "file:///etc"
    with pytest.raises(ProviderError, match="non-http"):
        local.ollama_chat(config, "m", "s", "p")


@pytest.mark.parametrize(
    ("reply", "match"),
    [
        (_stream({"error": "model not found"}), "model not found"),
        (_stream({"message": {"content": "  "}, "done": True}), "no content"),
        (_Resp(b"not json\n"), "failed"),
        (urllib.error.URLError("refused"), "cannot reach"),
        (TimeoutError("timed out"), "timed out"),
        (
            urllib.error.HTTPError("u", 404, "nf", None, io.BytesIO(b"no such model")),  # type: ignore[arg-type]
            "HTTP 404: no such model",
        ),
    ],
)
def test_failures_raise_provider_error(sent, reply, match):
    sent[1].append(reply)
    with pytest.raises(ProviderError, match=match):
        local.ollama_chat(Config(), "m", "s", "p")


def test_agent_llm_uses_the_tuned_client_for_ollama(tmp_path, sent):
    calls, replies = sent
    replies.append(_stream({"message": {"content": "{}"}, "done": True}))
    ws = Workspace.open("acme", base=tmp_path)
    llm = AgentLLM(OllamaProvider(), Config(), ws.gateway(), Budget(), model="m", num_ctx=4096)
    assert llm.complete("a", "s", "p") == "{}"
    assert calls[0]["body"]["options"]["num_ctx"] == 4096


def test_a_timeout_stops_the_investigation_and_keeps_the_record(tmp_path, sent):
    sent[1].append(TimeoutError("timed out"))
    ws = Workspace.open("acme", base=tmp_path)
    ws.set_scope(["*.acme.com"], [])
    import_exchanges(ws, parse_burp(sample_burp()))
    llm = AgentLLM(OllamaProvider(), Config(), ws.gateway(), Budget(), model="m")
    inv = run_investigation(ws, llm)
    assert inv.status == "stopped" and "timed out" in inv.error
    assert ws.gateway().audit.entries()[-1]["outcome"] == "error"  # type: ignore[union-attr]
    sent[1].append(urllib.error.URLError("refused"))
    with pytest.raises(ModelCallFailed, match="cannot reach"):
        llm.complete("a", "s", "p")
