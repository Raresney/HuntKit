"""Agent calls to a local Ollama model, tuned for the agent loop.

The core Ollama provider sends one blocking request with the server defaults.
That breaks agents on ordinary hardware in three ways, all seen on a 6 GB GPU:

* Ollama's default context is 4096 tokens. An agent's history passes that after
  a few tool results and the server silently drops the oldest tokens, which
  are the system rules.
* A 14B model partly on the CPU writes about 5 tokens a second, so one long
  reply outlives the whole-request timeout.
* Small models drift out of the one-JSON-object reply format.

So agents ask for a larger context, stream the reply (the timeout then applies
between chunks, not to the whole answer), cap the reply length and request
JSON output, which Ollama enforces with a grammar.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from ...ai.providers import ProviderError
from ...core.config import Config

NUM_CTX = 16384
NUM_PREDICT = 2048
TEMPERATURE = 0.2
CHUNK_TIMEOUT = 120


def ollama_chat(
    config: Config,
    model: str,
    system: str,
    prompt: str,
    *,
    num_ctx: int = NUM_CTX,
    num_predict: int = NUM_PREDICT,
    chunk_timeout: int = CHUNK_TIMEOUT,
) -> str:
    url = config.ai.endpoint.rstrip("/") + "/api/chat"
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ProviderError(f"refusing non-http(s) provider URL (scheme: {scheme or 'none'})")
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
        "stream": True,
        "format": "json",
        "options": {"num_ctx": num_ctx, "num_predict": num_predict, "temperature": TEMPERATURE},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"content-type": "application/json"},
    )
    parts: list[str] = []
    try:
        # scheme guarded to http(s) above
        with urllib.request.urlopen(req, timeout=chunk_timeout) as resp:  # nosec B310
            for line in resp:
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if chunk.get("error"):
                    raise ProviderError(f"Ollama: {chunk['error']}")
                parts.append((chunk.get("message") or {}).get("content", ""))
                if chunk.get("done"):
                    break
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:400]
        raise ProviderError(f"{url}: HTTP {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise ProviderError(f"cannot reach {url}: {e.reason}") from None
    except (TimeoutError, OSError, ValueError) as e:
        raise ProviderError(f"request to {url} failed: {e}") from None
    text = "".join(parts).strip()
    if not text:
        raise ProviderError("Ollama returned no content (is the model pulled?)")
    return text
