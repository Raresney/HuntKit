"""A Repeater draft: one HTTP request proposed from a captured exchange.

A draft always starts from an exchange already in the workspace and may only
change its method, path, query, a few headers, and the body. It keeps the
exchange's scheme, host and port, so a model can never point a draft at
another host. Credential headers can be removed (to test missing auth) but
never given a value: the model only ever saw redacted traffic, so any value
it wrote there would be invented.

Nothing here sends a request. The operator approves a draft, the bridge hands
it to Burp Repeater, and the operator sends it by hand.
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any

from ..traffic.model import Exchange
from ..traffic.redact import MASK, SENSITIVE_HEADERS

PROPOSED = "proposed"
APPROVED = "approved"
REJECTED = "rejected"
DELIVERED = "delivered"
STATUSES = (PROPOSED, APPROVED, REJECTED, DELIVERED)

METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
# Methods that usually change server state; the CLI and Burp flag them.
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Headers the request line and Burp own; a draft may not set them.
RESERVED_HEADERS = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te"}
)
CHANGE_KEYS = frozenset({"method", "path", "query", "headers", "body"})

MAX_PATH = 2000
MAX_HEADER_VALUE = 1000
MAX_BODY = 20_000
MAX_TEXT = 600

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
_CTL = re.compile(r"[\x00-\x1f\x7f]")


class DraftError(ValueError):
    """The proposed changes cannot become a draft."""


@dataclass(frozen=True)
class Draft:
    base_exchange: str
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: str
    title: str
    rationale: str = ""
    expect: str = ""
    hypothesis: str = ""
    author: str = ""
    investigation: str = ""
    status: str = PROPOSED
    created: str = ""
    id: str = field(default="")

    def __post_init__(self) -> None:
        if not self.id:
            object.__setattr__(self, "id", draft_id(self.method, self.url, self.headers, self.body))

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.url).hostname or ""

    @property
    def unsafe(self) -> bool:
        return self.method in UNSAFE_METHODS

    @property
    def redacted_headers(self) -> tuple[str, ...]:
        return tuple(n for n, v in self.headers if MASK in v)

    def raw(self) -> str:
        """The request as Burp Repeater takes it: HTTP/1.1, CRLF, Content-Length set."""
        parts = urllib.parse.urlsplit(self.url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        lines = [f"{self.method} {target} HTTP/1.1", f"Host: {parts.netloc}"]
        lines += [f"{name}: {value}" for name, value in self.headers]
        body = self.body.encode()
        if body or self.method in ("POST", "PUT", "PATCH"):
            lines.append(f"Content-Length: {len(body)}")
        return "\r\n".join(lines) + "\r\n\r\n" + self.body

    def with_status(self, status: str) -> Draft:
        if status not in STATUSES:
            raise DraftError(f"unknown status {status!r}")
        data = self.to_dict()
        data["status"] = status
        return Draft.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["headers"] = [list(h) for h in self.headers]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Draft:
        return cls(
            base_exchange=str(data["base_exchange"]),
            method=str(data["method"]),
            url=str(data["url"]),
            headers=tuple((str(k), str(v)) for k, v in data.get("headers", [])),
            body=str(data.get("body", "")),
            title=str(data.get("title", "")),
            rationale=str(data.get("rationale", "")),
            expect=str(data.get("expect", "")),
            hypothesis=str(data.get("hypothesis", "")),
            author=str(data.get("author", "")),
            investigation=str(data.get("investigation", "")),
            status=str(data.get("status", PROPOSED)),
            created=str(data.get("created", "")),
            id=str(data.get("id", "")),
        )


def draft_id(method: str, url: str, headers: tuple[tuple[str, str], ...], body: str) -> str:
    """Same request, same id, so a second proposal of it is a duplicate."""
    head = "\n".join(f"{k.lower()}: {v}" for k, v in headers)
    digest = hashlib.sha256(f"{method}\n{url}\n{head}\n{body}".encode()).hexdigest()
    return "DR-" + digest[:10]


def _clean(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str):
        raise DraftError(f"{what} must be a string")
    if _CTL.search(value):
        raise DraftError(f"{what} contains control characters")
    if len(value) > limit:
        raise DraftError(f"{what} is over {limit} characters")
    return value


def _method(value: Any, base: str) -> str:
    if value is None:
        return base
    method = _clean(value, "method", 10).upper()
    if method not in METHODS:
        raise DraftError(f"method {method!r} is not allowed")
    return method


def _path(value: Any, base: str, base_host: str = "") -> str:
    if value is None:
        return base
    path = _clean(value, "path", MAX_PATH)
    # Small local models sometimes emit a full URL where a path is expected.
    # Accept it only when it points at the request's own host, and keep just
    # the path. The draft is rebuilt against the base host either way, so a
    # mismatched host is a sign of a confused model, not a redirect to honour.
    split = urllib.parse.urlsplit(path)
    if split.scheme:
        if split.scheme not in ("http", "https") or not split.netloc:
            raise DraftError(f"path is not a valid URL or path, got {path[:80]!r}")
        if (split.hostname or "").casefold() != base_host.casefold():
            raise DraftError(
                f"path points to a different host ({split.hostname!r}) than the request"
            )
        path = split.path or "/"
    if not path.startswith("/") or path.startswith("//"):
        raise DraftError(f"path must start with a single /, got {path[:80]!r}")
    if any(c in path for c in " ?#\\"):
        raise DraftError("path may not contain spaces, ?, # or backslashes")
    if "{" in path or "}" in path:
        raise DraftError("path still has a {placeholder}; give a real value")
    return path


def _query(value: Any, base: str) -> str:
    if value is None:
        return base
    if not isinstance(value, dict):
        raise DraftError("query must be an object of name -> value")
    pairs = urllib.parse.parse_qsl(base, keep_blank_values=True)
    for name, val in value.items():
        name = _clean(name, "query name", 200)
        if val is None:
            pairs = [(k, v) for k, v in pairs if k != name]
            continue
        val = _clean(val, f"query value for {name}", MAX_HEADER_VALUE)
        # Replace the first occurrence in place and drop later repeats of a
        # changed name; names the model does not touch keep all their values.
        if any(k == name for k, _ in pairs):
            first = next(i for i, (k, _) in enumerate(pairs) if k == name)
            pairs = [p for i, p in enumerate(pairs) if p[0] != name or i == first]
            pairs[first] = (name, val)
        else:
            pairs.append((name, val))
    return urllib.parse.urlencode(pairs)


def _headers(value: Any, base: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    out = [(n, v) for n, v in base if n.lower() not in RESERVED_HEADERS]
    if value is None:
        return tuple(out)
    if not isinstance(value, dict):
        raise DraftError("headers must be an object of name -> value")
    for name, val in value.items():
        name = _clean(name, "header name", 64)
        if not _TOKEN.match(name):
            raise DraftError(f"bad header name {name!r}")
        lower = name.lower()
        if lower in RESERVED_HEADERS:
            raise DraftError(f"header {name} is set by the request itself")
        out = [(n, v) for n, v in out if n.lower() != lower]
        if val is None or val == "":
            continue  # removal
        if lower in SENSITIVE_HEADERS:
            raise DraftError(f"header {name} can be removed but not given a value")
        out.append((name, _clean(val, f"header {name}", MAX_HEADER_VALUE)))
    return tuple(out)


def build_draft(
    base: Exchange,
    changes: Any,
    *,
    title: str,
    rationale: str = "",
    expect: str = "",
    hypothesis: str = "",
    author: str = "",
    investigation: str = "",
    created: str = "",
) -> Draft:
    """Apply ``changes`` to ``base``; raise DraftError when any of them is unsafe."""
    if changes is None:
        changes = {}
    if not isinstance(changes, dict):
        raise DraftError("changes must be an object")
    unknown = sorted(set(changes) - CHANGE_KEYS)
    if unknown:
        raise DraftError(f"unknown change(s): {', '.join(unknown)}")
    parts = urllib.parse.urlsplit(base.url)
    method = _method(changes.get("method"), base.method)
    path = _path(changes.get("path"), parts.path or "/", parts.hostname or "")
    query = _query(changes.get("query"), parts.query)
    headers = _headers(changes.get("headers"), base.request_headers)
    body = base.request_body
    if "body" in changes:
        body = "" if changes["body"] is None else _clean_body(changes["body"])
    url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, ""))
    return Draft(
        base_exchange=base.id,
        method=method,
        url=url,
        headers=headers,
        body=body,
        title=_text(title) or "untitled",
        rationale=_text(rationale),
        expect=_text(expect),
        hypothesis=_text(hypothesis),
        author=author,
        investigation=investigation,
        created=created,
    )


def _clean_body(value: Any) -> str:
    if not isinstance(value, str):
        raise DraftError("body must be a string")
    if len(value) > MAX_BODY:
        raise DraftError(f"body is over {MAX_BODY} characters")
    return value


def _text(value: Any) -> str:
    """Free text from the model: control characters become spaces, then trimmed."""
    if not isinstance(value, str):
        return ""
    return " ".join(_CTL.sub(" ", value).split())[:MAX_TEXT]
