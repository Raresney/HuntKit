"""Turn raw request/response pairs into redacted evidence text.

The request side goes through the same redaction as a traffic import. The
response body, which a traffic import drops, is kept here, after
``scrub_body`` has masked credential-looking members and the secret catalog
has run over it. Both sides are capped so one huge response cannot fill the
workspace.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ..traffic.importers import BurpItem, burp_items, exchange_from_raw
from ..traffic.model import Exchange
from ..traffic.parse import split_raw
from ..traffic.redact import Counter, scrub_body

MAX_BODY = 64 * 1024
CUT = "\n[truncated by HuntKit]\n"


@dataclass(frozen=True)
class Capture:
    exchange: Exchange  # redacted, as a traffic import would store it
    request_text: str
    response_text: str
    redactions: int
    truncated: bool

    @property
    def host(self) -> str:
        return self.exchange.host


def _cap(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_BODY:
        return text, False
    return text[:MAX_BODY] + CUT, True


def _target(url: str) -> str:
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def capture_pair(
    source: str,
    url: str,
    raw_request: str,
    raw_response: str,
    *,
    method: str = "",
    status: int | None = None,
) -> Capture:
    ex = exchange_from_raw(source, url, raw_request, raw_response, method=method, status=status)
    counter = Counter()
    resp_body = ""
    if raw_response:
        _, _, resp_body = split_raw(raw_response)
    req_body, req_cut = _cap(ex.request_body)
    resp_body, resp_cut = _cap(scrub_body(resp_body, counter))

    head = [f"{ex.method} {_target(ex.url)} HTTP/1.1"]
    head += [f"{k}: {v}" for k, v in ex.request_headers]
    request_text = "\n".join(head) + "\n\n" + req_body

    status_line = f"HTTP/1.1 {ex.status}" if ex.status is not None else "HTTP/1.1"
    lines = [status_line] + [f"{k}: {v}" for k, v in ex.response_headers]
    response_text = "\n".join(lines) + "\n\n" + resp_body

    return Capture(
        exchange=ex,
        request_text=request_text,
        response_text=response_text,
        redactions=ex.redactions + counter.count,
        truncated=req_cut or resp_cut,
    )


def captures_from_burp(data: str) -> list[Capture]:
    """Every item of a Burp "Save items" export, redacted, with its response body."""
    return [_from_item(it) for it in burp_items(data)]


def _from_item(it: BurpItem) -> Capture:
    return capture_pair("burp", it.url, it.request, it.response, method=it.method, status=it.status)
