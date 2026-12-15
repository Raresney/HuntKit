"""The local bridge the Burp extension talks to.

It is a small HTTP server with three jobs. It accepts requests and responses
that Burp captured and feeds them to the traffic engine, so they get the same
redaction, scope check and endpoint inventory as a file import. It hands
approved Repeater drafts to the extension, one at a time, which opens each in
a Repeater tab for the operator to send. And it stores pairs the operator
picked in Burp as evidence for a finding, redacted like an ``evidence add``.

Each guard below blocks a specific way in:

- It binds to a loopback address only, so nothing off the machine can reach it.
- Every request needs the per-session bearer token, compared in constant time.
- The ``Host`` header must name the loopback address and port. A web page that
  rebinds its DNS name to 127.0.0.1 would send its own host name and fail here.
- Requests that carry an ``Origin`` header are refused. Browsers add one to
  cross-site requests; the extension never sends one.
- Bodies and batches have size limits, enforced before the body is read.

The bridge never sends traffic to a target, drafts included. Evidence arrives
from requests the operator already sent from Burp.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import logging
import secrets
import threading
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from ...core.workspace import Workspace
from ..drafts.model import DraftError
from ..drafts.store import mark_delivered, next_deliverable
from ..evidence.capture import capture_pair
from ..evidence.model import EvidenceError
from ..evidence.store import add_evidence, assess_finding, list_findings
from ..traffic.importers import TrafficImportError, exchange_from_raw
from ..traffic.store import ImportResult, import_exchanges

log = logging.getLogger("huntkit.godmode.bridge")

API = "/v1"
SOURCE = "burp-live"
ACTOR = "burp-bridge"
DEFAULT_PORT = 8765
MAX_BODY = 16 * 1024 * 1024
MAX_ITEMS = 500
# An oversized body up to this size is read and dropped before the 413, so the
# client gets the answer instead of a reset; past it the connection is cut.
DRAIN_LIMIT = 1024 * 1024
DRAIN_TIMEOUT = 2.0
# A client that stops sending its body is cut off after this many seconds.
BODY_TIMEOUT = 30.0


class BridgeError(ValueError):
    """The bridge cannot start with the given settings."""


class BadItem(ValueError):
    """One item in a batch is malformed."""


def new_token() -> str:
    return secrets.token_urlsafe(32)


def _b64(value: Any, field: str) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        raise BadItem(f"{field} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError) as exc:
        raise BadItem(f"{field} is not valid base64") from exc


def parse_item(item: Any) -> tuple[str, str, str, str, int | None]:
    """Validate one batch item: (url, raw request, raw response, method, status)."""
    if not isinstance(item, dict):
        raise BadItem("each item must be an object")
    url = item.get("url")
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        raise BadItem("item url must be an http(s) URL")
    request = _b64(item.get("request"), "request")
    if not request:
        raise BadItem("item request is required")
    method = item.get("method") or ""
    status = item.get("status")
    if not isinstance(method, str):
        raise BadItem("item method must be a string")
    if status is not None and not isinstance(status, int):
        raise BadItem("item status must be an integer")
    return url, request, _b64(item.get("response"), "response"), method, status


@dataclass
class Stats:
    batches: int = 0
    received: int = 0
    added: int = 0
    duplicates: int = 0
    out_of_scope: int = 0
    rejected: int = 0
    drafts_delivered: int = 0
    evidence_stored: int = 0


class BridgeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        ws: Workspace,
        *,
        token: str,
        host: str = "127.0.0.1",
        port: int = DEFAULT_PORT,
        max_body: int = MAX_BODY,
        max_items: int = MAX_ITEMS,
        evidence: bool = True,
    ) -> None:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError as exc:
            raise BridgeError(f"bind address must be an IP, got {host!r}") from exc
        if not loopback:
            raise BridgeError(f"refusing to bind {host}: the bridge listens on loopback only")
        if len(token) < 16:
            raise BridgeError("bridge token is too short")
        self.ws = ws
        self.token = token
        self.max_body = max_body
        self.max_items = max_items
        self.evidence = evidence  # the license grants evidence_engine
        self.stats = Stats()
        self._lock = threading.Lock()
        super().__init__((host, port), BridgeHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        host = str(self.server_address[0])
        shown = f"[{host}]" if ":" in host else host
        return f"http://{shown}:{self.port}"

    def allowed_hosts(self) -> set[str]:
        return {f"{h}:{self.port}" for h in ("127.0.0.1", "localhost", "[::1]")}

    def ingest(self, items: list[Any]) -> tuple[ImportResult, list[str]]:
        exchanges = []
        errors: list[str] = []
        for i, item in enumerate(items):
            try:
                url, req, resp, method, status = parse_item(item)
                ex = exchange_from_raw(SOURCE, url, req, resp, method=method, status=status)
            except (BadItem, TrafficImportError) as exc:
                errors.append(f"item {i}: {exc}")
                continue
            exchanges.append(ex)
        # One writer at a time: the store rewrites its files on every import.
        with self._lock:
            result = import_exchanges(self.ws, exchanges, actor=ACTOR)
            st = self.stats
            st.batches += 1
            st.received += len(items)
            st.added += result.added
            st.duplicates += result.duplicates
            st.out_of_scope += result.out_of_scope
            st.rejected += len(errors)
        return result, errors

    def next_draft(self) -> dict[str, Any]:
        """The next approved draft, flat so the extension's tiny JSON reader copes."""
        draft = next_deliverable(self.ws, self.ws.gateway(), ACTOR)
        if draft is None:
            return {"id": None}
        return {
            "id": draft.id,
            "title": draft.title,
            "url": draft.url,
            "method": draft.method,
            "unsafe": draft.unsafe,
            "raw": draft.raw(),
        }

    def ack_draft(self, draft_id: str) -> None:
        with self._lock:
            mark_delivered(self.ws, self.ws.gateway(), ACTOR, draft_id)
            self.stats.drafts_delivered += 1

    def findings(self) -> dict[str, Any]:
        """Findings that can take evidence, one per line: id, host, confidence, title.

        Tab-separated text keeps the extension's JSON reader to flat strings.
        Titles are already single-line with control characters removed.
        """
        lines = []
        for finding in list_findings(self.ws):
            _, _, result = assess_finding(self.ws, finding.id)
            if result.refuted:
                continue
            lines.append(
                "\t".join((finding.id, finding.host, result.confidence.label, finding.title))
            )
        return {"count": len(lines), "findings": "\n".join(lines)}

    def store_evidence(self, doc: dict[str, Any]) -> dict[str, Any]:
        """Store the batch as evidence; raise EvidenceError or BadItem when it cannot."""
        finding_id, kind, note = doc.get("finding"), doc.get("kind"), doc.get("note", "")
        items = doc.get("items")
        if not isinstance(finding_id, str) or not isinstance(kind, str):
            raise BadItem("finding and kind must be strings")
        if not isinstance(note, str):
            raise BadItem("note must be a string")
        if not isinstance(items, list) or not items:
            raise BadItem("items must be a non-empty list")
        if len(items) > self.max_items:
            raise BadItem(f"batch over {self.max_items} items")
        captures = []
        for i, item in enumerate(items):
            try:
                url, req, resp, method, status = parse_item(item)
                cap = capture_pair(SOURCE, url, req, resp, method=method, status=status)
            except (BadItem, TrafficImportError) as exc:
                raise BadItem(f"item {i}: {exc}") from exc
            captures.append(cap)
        with self._lock:
            gateway = self.ws.gateway()
            result = add_evidence(
                self.ws, gateway, ACTOR, finding_id, captures, kind=kind, note=note
            )
            _, _, assessment = assess_finding(self.ws, finding_id)
            self.stats.evidence_stored += len(result.added)
        return {
            "finding": finding_id,
            "added": len(result.added),
            "ids": " ".join(item.id for item in result.added),
            "duplicates": result.duplicates,
            "refused": len(result.refused),
            "errors": "; ".join(result.refused[:20]),
            "confidence": assessment.confidence.label,
        }


class BridgeHandler(BaseHTTPRequestHandler):
    server: BridgeServer
    server_version = "HuntKitBridge/1"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        log.debug("bridge %s - " + format, self.client_address[0], *args)

    def _send(self, code: int, body: dict[str, Any], *, close: bool = False) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        if close:
            self.close_connection = True
            self.send_header("Connection", "close")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _drain(self, length: int) -> None:
        """Read and drop a refused body, so closing does not reset the connection.

        Windows answers a close with unread data by a reset, and the client then
        sees an aborted connection instead of the 413. Bounded in size and time.
        """
        if not 0 < length <= DRAIN_LIMIT:
            return
        self.connection.settimeout(DRAIN_TIMEOUT)
        try:
            while length > 0:
                chunk = self.rfile.read(min(length, 65536))
                if not chunk:
                    return
                length -= len(chunk)
        except OSError:
            return

    def _guard(self) -> bool:
        """Run the checks every request must pass; answer and return False if one fails."""
        if self.headers.get("Host", "").lower() not in self.server.allowed_hosts():
            self._send(421, {"error": "unexpected Host header"}, close=True)
            return False
        if self.headers.get("Origin") is not None:
            self._send(403, {"error": "browser requests are not accepted"}, close=True)
            return False
        auth = self.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            token.strip().encode(), self.server.token.encode()
        ):
            self._send(401, {"error": "missing or wrong bridge token"}, close=True)
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if not self._guard():
            return
        if self.path == f"{API}/drafts/next":
            self._send(200, self.server.next_draft())
            return
        if self.path == f"{API}/findings":
            if self._evidence_allowed():
                self._send(200, self.server.findings())
            return
        if self.path != f"{API}/session":
            self._send(404, {"error": "not found"})
            return
        srv = self.server
        self._send(
            200,
            {
                "program": srv.ws.program,
                "scope": srv.ws.scope_in,
                "max_body": srv.max_body,
                "max_items": srv.max_items,
                "stats": asdict(srv.stats),
            },
        )

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        if not self._guard():
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(411, {"error": "Content-Length required"}, close=True)
            return
        if length < 0 or length > self.server.max_body:
            self._drain(length)
            self._send(413, {"error": f"body over {self.server.max_body} bytes"}, close=True)
            return
        # Read the body before any other answer, so the client is never cut off
        # mid-upload (Windows resets connections that close with unread data).
        self.connection.settimeout(BODY_TIMEOUT)
        try:
            raw = self.rfile.read(length)
        except OSError:
            self.close_connection = True
            return
        if self.path not in (f"{API}/exchanges", f"{API}/drafts/ack", f"{API}/evidence"):
            self._send(404, {"error": "not found"})
            return
        if "application/json" not in self.headers.get("Content-Type", "").lower():
            self._send(415, {"error": "send application/json"})
            return
        try:
            doc = json.loads(raw)
        except ValueError:
            self._send(400, {"error": "body is not JSON"})
            return
        if self.path == f"{API}/drafts/ack":
            self._ack(doc)
            return
        if self.path == f"{API}/evidence":
            self._evidence(doc)
            return
        items = doc.get("items") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            self._send(400, {"error": 'expected {"items": [...]}'})
            return
        if len(items) > self.server.max_items:
            self._send(413, {"error": f"batch over {self.server.max_items} items"})
            return
        result, errors = self.server.ingest(items)
        self._send(
            200,
            {
                "received": len(items),
                "added": result.added,
                "duplicates": result.duplicates,
                "out_of_scope": result.out_of_scope,
                "rejected": len(errors),
                "errors": errors[:20],
                "endpoints": result.endpoints,
            },
        )

    def _ack(self, doc: Any) -> None:
        draft_id = doc.get("id") if isinstance(doc, dict) else None
        if not isinstance(draft_id, str):
            self._send(400, {"error": 'expected {"id": "<draft id>"}'})
            return
        try:
            self.server.ack_draft(draft_id)
        except DraftError as exc:
            self._send(409, {"error": str(exc)})
            return
        self._send(200, {"id": draft_id, "status": "delivered"})

    def _evidence_allowed(self) -> bool:
        if not self.server.evidence:
            self._send(403, {"error": "your license does not include evidence_engine"})
        return self.server.evidence

    def _evidence(self, doc: Any) -> None:
        if not self._evidence_allowed():
            return
        if not isinstance(doc, dict):
            self._send(400, {"error": 'expected {"finding", "kind", "items": [...]}'})
            return
        try:
            body = self.server.store_evidence(doc)
        except BadItem as exc:
            self._send(400, {"error": str(exc)})
            return
        except EvidenceError as exc:
            self._send(409, {"error": str(exc)})
            return
        self._send(200, body)
