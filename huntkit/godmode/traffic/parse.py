"""Turn raw request/response parts into a redacted ``Exchange``.

Importers hand this module plain strings (headers, bodies, URL), so the
redaction and parameter rules live in one place whatever the source format.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from .model import COOKIE, FORM, JSON, MULTIPART, QUERY, Exchange, Param
from .redact import MASK, Counter, is_sensitive_name, redact_header, redact_value, scrub_text

# Request bodies are kept for later replay; past this size they are cut.
MAX_BODY = 64 * 1024
# A value shorter than this is too common to count as reflected.
MIN_REFLECT = 4

Headers = list[tuple[str, str]]


class BadUrl(ValueError):
    """The URL of an exchange cannot be read (for example a port out of range)."""


_MULTIPART_PART = re.compile(
    r'(name="(?P<name>[^"]*)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(?P<value>.*?)(?=\r?\n--)',
    re.DOTALL,
)


def split_raw(raw: str) -> tuple[str, Headers, str]:
    """Split a raw HTTP message into (start line, headers, body)."""
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    headers: Headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return lines[0].strip(), headers, body


def header(headers: Headers, name: str) -> str:
    lower = name.lower()
    return next((v for k, v in headers if k.lower() == lower), "")


def status_from_line(line: str) -> int | None:
    parts = line.split()
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


def _flatten_json(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    if isinstance(value, dict):
        out: list[tuple[str, str]] = []
        for k, v in value.items():
            out.extend(_flatten_json(v, f"{prefix}.{k}" if prefix else str(k)))
        return out
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_flatten_json(v, f"{prefix}[]"))
        return out
    if value is None:
        return [(prefix, "")]
    return [(prefix, value if isinstance(value, str) else json.dumps(value))]


def _redact_json(value: Any, counter: Counter, key: str = "") -> Any:
    if isinstance(value, dict):
        return {k: _redact_json(v, counter, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_json(v, counter, key) for v in value]
    if isinstance(value, str):
        return redact_value(key, value, counter)
    if value is not None and key and is_sensitive_name(key):
        counter.add()
        return MASK
    return value


def _body_params(body: str, content_type: str, counter: Counter) -> tuple[list[Param], str]:
    """Extract body parameters and return the body rewritten with masks."""
    ctype = content_type.lower()
    if "json" in ctype:
        try:
            data = json.loads(body)
        except ValueError:
            return [], scrub_text(body, counter)
        clean = _redact_json(data, counter)
        params = [Param(n, JSON, v) for n, v in _flatten_json(clean) if n]
        return params, json.dumps(clean, separators=(",", ":"))
    if "x-www-form-urlencoded" in ctype:
        pairs = [(k, redact_value(k, v, counter)) for k, v in parse_qsl(body, True)]
        return [Param(k, FORM, v) for k, v in pairs], urlencode(pairs, safe="[]")
    if "multipart/form-data" in ctype:
        found: list[Param] = []

        def _part(m: re.Match[str]) -> str:
            name, value = m.group("name"), m.group("value")
            if 'filename="' in m.group(1):
                found.append(Param(name, MULTIPART, "(file)"))
                return m.group(0)
            clean = redact_value(name, value, counter)
            found.append(Param(name, MULTIPART, clean))
            return m.group(1) + clean

        cleaned = _MULTIPART_PART.sub(_part, body)
        return found, cleaned
    return [], scrub_text(body, counter)


def _reflected(params: list[Param], response_body: str) -> tuple[str, ...]:
    if not response_body:
        return ()
    names = {
        p.name
        for p in params
        if len(p.value) >= MIN_REFLECT and MASK not in p.value and p.value in response_body
    }
    return tuple(sorted(names))


def build_exchange(
    *,
    source: str,
    method: str,
    url: str,
    request_headers: Headers,
    request_body: str,
    status: int | None,
    response_headers: Headers,
    response_body: str,
    mime: str = "",
    response_length: int | None = None,
) -> Exchange:
    """Normalize and redact one request/response pair."""
    counter = Counter()
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or header(request_headers, "host").split(":")[0]).lower()
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:  # out of range or not a number
        raise BadUrl(f"bad port in {url[:200]!r}") from exc
    if "@" in parts.netloc:  # user:password@host never reaches the disk
        counter.add()
        netloc = parts.netloc.rpartition("@")[2]
        parts = parts._replace(netloc=netloc)

    query_pairs = [(k, redact_value(k, v, counter)) for k, v in parse_qsl(parts.query, True)]
    params = [Param(k, QUERY, v) for k, v in query_pairs]
    clean_query = urlencode(query_pairs, safe="[]/:")
    clean_path = scrub_text(parts.path, counter) or "/"
    clean_url = parts._replace(path=clean_path, query=clean_query, fragment="").geturl()

    cookie = header(request_headers, "cookie")
    for piece in cookie.split(";"):
        name = piece.strip().partition("=")[0]
        if name:
            params.append(Param(name, COOKIE, MASK))

    body_params, clean_body = _body_params(
        request_body, header(request_headers, "content-type"), counter
    )
    params.extend(body_params)
    reflected = _reflected(params, response_body)

    clean_req = tuple((k, redact_header(k, v, counter)) for k, v in request_headers)
    clean_resp = tuple((k, redact_header(k, v, counter)) for k, v in response_headers)
    if not mime:
        mime = header(response_headers, "content-type").split(";")[0].strip()

    return Exchange(
        source=source,
        method=method.upper(),
        url=clean_url,
        scheme=scheme,
        host=host,
        port=port,
        path=clean_path,
        status=status,
        mime=mime,
        request_headers=clean_req,
        request_body=clean_body[:MAX_BODY],
        response_headers=clean_resp,
        response_length=len(response_body) if response_length is None else response_length,
        params=tuple(params),
        reflected=reflected,
        redactions=counter.count,
    )
