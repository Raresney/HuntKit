"""Read Burp "Save items" XML and HAR files into redacted exchanges.

Both readers work on a file the operator exported from their own proxy. They
never contact a host. The Burp reader refuses any document that declares an
entity, which rules out the entity-expansion attacks the stdlib XML parser
would otherwise be open to.
"""

from __future__ import annotations

import base64
import binascii
import json
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .model import Exchange
from .parse import BadUrl, Headers, build_exchange, split_raw, status_from_line

# Exports bigger than this are refused instead of read into memory.
MAX_FILE = 256 * 1024 * 1024

BURP = "burp"
HAR = "har"
FORMATS = (BURP, HAR)


class TrafficImportError(ValueError):
    """The file is not a readable Burp or HAR export."""


def _decode(text: str, is_base64: bool) -> str:
    if not is_base64:
        return text
    try:
        return base64.b64decode(text, validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError) as exc:
        raise TrafficImportError(f"bad base64 payload: {exc}") from exc


def detect_format(data: str) -> str:
    head = data.lstrip()[:512]
    if head.startswith("<"):
        return BURP
    if head.startswith("{"):
        return HAR
    raise TrafficImportError("unrecognized format: expected Burp XML or HAR JSON")


def read_export(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE:
        raise TrafficImportError(f"{path.name} is {size} bytes, over the {MAX_FILE} byte limit")
    return path.read_text(encoding="utf-8", errors="replace")


def exchange_from_raw(
    source: str,
    url: str,
    raw_request: str,
    raw_response: str = "",
    *,
    method: str = "",
    status: int | None = None,
    mime: str = "",
    response_length: int | None = None,
) -> Exchange:
    """Build a redacted exchange from raw HTTP messages (Burp XML, the live bridge).

    The method falls back to the request line, and ``status`` is used only when
    the raw response has no status line. An unreadable URL raises
    TrafficImportError.
    """
    line, req_headers, req_body = split_raw(raw_request)
    resp_headers: Headers = []
    resp_body = ""
    if raw_response:
        resp_line, resp_headers, resp_body = split_raw(raw_response)
        status = status_from_line(resp_line) or status
    try:
        return build_exchange(
            source=source,
            method=(method or line.split(" ")[0] or "GET").strip(),
            url=url,
            request_headers=req_headers,
            request_body=req_body,
            status=status,
            response_headers=resp_headers,
            response_body=resp_body,
            mime=mime,
            response_length=response_length,
        )
    except BadUrl as exc:
        raise TrafficImportError(str(exc)) from exc


@dataclass(frozen=True)
class BurpItem:
    """One raw item from a Burp "Save items" export, before redaction."""

    url: str
    request: str
    response: str
    method: str
    status: int | None
    mime: str
    length: int | None


def burp_items(data: str) -> list[BurpItem]:
    """The raw items of a Burp export. Callers must redact before storing."""
    if "<!ENTITY" in data.upper():
        raise TrafficImportError("refusing Burp XML that declares entities")
    try:
        root = ET.fromstring(data)  # nosec B314
    except ET.ParseError as exc:
        raise TrafficImportError(f"invalid Burp XML: {exc}") from exc

    out: list[BurpItem] = []
    for item in root.iter("item"):
        url = (item.findtext("url") or "").strip()
        req_el = item.find("request")
        if not url or req_el is None:
            continue
        raw_req = _decode(req_el.text or "", req_el.get("base64") == "true")
        resp_el = item.find("response")
        raw_resp = ""
        if resp_el is not None and resp_el.text:
            raw_resp = _decode(resp_el.text, resp_el.get("base64") == "true")
        status_text = (item.findtext("status") or "").strip()
        length_text = (item.findtext("responselength") or "").strip()
        out.append(
            BurpItem(
                url=url,
                request=raw_req,
                response=raw_resp,
                method=(item.findtext("method") or "").strip(),
                status=int(status_text) if status_text.isdigit() else None,
                mime=(item.findtext("mimetype") or "").strip(),
                length=int(length_text) if length_text.isdigit() else None,
            )
        )
    return out


def parse_burp(data: str) -> list[Exchange]:
    """Exchanges from a Burp export; an item with an unreadable URL is skipped."""
    out = []
    for it in burp_items(data):
        try:
            ex = exchange_from_raw(
                BURP,
                it.url,
                it.request,
                it.response,
                method=it.method,
                status=it.status,
                mime=it.mime,
                response_length=it.length,
            )
        except TrafficImportError:
            continue
        out.append(ex)
    return out


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _har_headers(items: Any) -> Headers:
    if not isinstance(items, list):
        return []
    return [
        (str(h.get("name", "")), str(h.get("value", "")))
        for h in items
        if isinstance(h, dict) and h.get("name")
    ]


def parse_har(data: str) -> list[Exchange]:
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise TrafficImportError(f"invalid HAR JSON: {exc}") from exc
    entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise TrafficImportError("HAR has no log.entries list")

    out: list[Exchange] = []
    for entry in entries:
        req = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(req, dict) or not req.get("url"):
            continue
        resp = _obj(entry.get("response"))
        post = _obj(req.get("postData"))
        req_headers = _har_headers(req.get("headers"))
        body = str(post.get("text") or "")
        if post.get("mimeType") and not any(k.lower() == "content-type" for k, _ in req_headers):
            req_headers.append(("Content-Type", str(post["mimeType"])))

        content = _obj(resp.get("content"))
        resp_body = _decode(str(content.get("text") or ""), content.get("encoding") == "base64")
        status = resp.get("status")
        size = content.get("size")

        try:
            ex = build_exchange(
                source=HAR,
                method=str(req.get("method") or "GET"),
                url=str(req["url"]),
                request_headers=req_headers,
                request_body=body,
                status=int(status) if isinstance(status, int) and status > 0 else None,
                response_headers=_har_headers(resp.get("headers")),
                response_body=resp_body,
                mime=str(content.get("mimeType") or "").split(";")[0].strip(),
                response_length=size if isinstance(size, int) and size >= 0 else None,
            )
        except BadUrl:
            continue  # skip the entry, keep the rest of the file
        out.append(ex)
    return out


def parse_export(data: str, fmt: str = "auto") -> list[Exchange]:
    """Parse an export in ``fmt`` ("burp", "har", or "auto" to sniff it)."""
    if fmt == "auto":
        fmt = detect_format(data)
    if fmt == BURP:
        return parse_burp(data)
    if fmt == HAR:
        return parse_har(data)
    raise TrafficImportError(f"unknown format {fmt!r}; use one of: auto, {', '.join(FORMATS)}")
