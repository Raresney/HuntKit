"""The normalized record for one imported HTTP request/response pair.

Every importer (Burp saved items, HAR) produces ``Exchange`` objects that are
already redacted, so nothing downstream ever sees a raw credential. The
response body is not stored: the importer keeps its length, its content type,
and the names of the request parameters whose values it reflected.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

# Where a parameter was found in the request.
QUERY = "query"
FORM = "form"
JSON = "json"
MULTIPART = "multipart"
COOKIE = "cookie"
PATH = "path"

LOCATIONS = (QUERY, FORM, JSON, MULTIPART, COOKIE, PATH)


@dataclass(frozen=True)
class Param:
    name: str
    location: str
    value: str  # redacted when the name or the value looks sensitive


@dataclass(frozen=True)
class Exchange:
    source: str  # "burp" or "har"
    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    status: int | None
    mime: str
    request_headers: tuple[tuple[str, str], ...]
    request_body: str
    response_headers: tuple[tuple[str, str], ...]
    response_length: int
    params: tuple[Param, ...] = ()
    reflected: tuple[str, ...] = ()  # param names whose value the response echoed
    redactions: int = 0
    id: str = field(default="")

    def __post_init__(self) -> None:
        if not self.id:
            object.__setattr__(self, "id", exchange_id(self.method, self.url, self.request_body))

    @property
    def origin(self) -> str:
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["request_headers"] = [list(h) for h in self.request_headers]
        data["response_headers"] = [list(h) for h in self.response_headers]
        data["reflected"] = list(self.reflected)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Exchange:
        return cls(
            source=data["source"],
            method=data["method"],
            url=data["url"],
            scheme=data["scheme"],
            host=data["host"],
            port=int(data["port"]),
            path=data["path"],
            status=data.get("status"),
            mime=data.get("mime", ""),
            request_headers=tuple((str(k), str(v)) for k, v in data.get("request_headers", [])),
            request_body=data.get("request_body", ""),
            response_headers=tuple((str(k), str(v)) for k, v in data.get("response_headers", [])),
            response_length=int(data.get("response_length", 0)),
            params=tuple(Param(**p) for p in data.get("params", [])),
            reflected=tuple(data.get("reflected", [])),
            redactions=int(data.get("redactions", 0)),
            id=data.get("id", ""),
        )


def exchange_id(method: str, url: str, body: str) -> str:
    """A stable id so re-importing the same request does not duplicate it."""
    digest = hashlib.sha256(f"{method}\n{url}\n{body}".encode()).hexdigest()
    return digest[:16]
