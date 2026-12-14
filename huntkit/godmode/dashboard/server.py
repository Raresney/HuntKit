"""The local dashboard server: a web view of one workspace.

It serves three static files, a set of GET routes that return JSON from
``data.py``, and three POST actions from ``actions.py`` (approve or reject a
draft, record a verdict, update a plan step). Nothing it does sends anything
to a target or a model. Each guard below blocks a specific way in:

- It binds to a loopback address only.
- The operator opens ``/?t=<token>`` once, from the URL the CLI prints. The
  server answers with an HttpOnly, SameSite=Strict session cookie and
  redirects to ``/`` so the token leaves the address bar. Every other request
  needs that cookie, compared in constant time.
- The ``Host`` header must name the loopback address and port, which stops a
  page that rebinds its DNS name to 127.0.0.1.
- A request whose ``Origin`` is not the dashboard's own, or whose
  ``Sec-Fetch-Site`` says it came from another site, is refused.
- A POST must also carry the dashboard's own ``Origin``, a JSON content type
  (which a cross-site form cannot send without a preflight the server never
  answers), and an ``X-HuntKit-CSRF`` header equal to a second random token
  the page reads from ``/api/session``. Its body is a JSON object of at most
  ``MAX_ACTION_BODY`` bytes. Every other method gets a 405.
- Pages carry a strict Content-Security-Policy (no inline script, no third
  party, no framing), ``nosniff`` and ``no-referrer``. The browser code puts
  workspace text in the page as text, never as markup.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import secrets
from collections.abc import Callable
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ...core.workspace import Workspace
from . import actions, data

log = logging.getLogger("huntkit.godmode.dashboard")

DEFAULT_PORT = 8770
COOKIE = "hk_dashboard"
STATIC = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
SAFE_FETCH_SITES = {"same-origin", "none"}
CSRF_HEADER = "X-HuntKit-CSRF"
MAX_ACTION_BODY = 16 * 1024
BODY_TIMEOUT = 5.0


class DashboardError(ValueError):
    """The dashboard cannot start with the given settings."""


def new_token() -> str:
    return secrets.token_urlsafe(32)


def _static(name: str) -> bytes:
    return resources.files(__package__).joinpath("static").joinpath(name).read_bytes()


Route = Callable[[Workspace, dict[str, str]], Any]


def _arg(query: dict[str, str], name: str) -> str:
    return query.get(name, "")


ROUTES: dict[str, Route] = {
    "/api/overview": lambda ws, q: data.overview(ws),
    "/api/paths": lambda ws, q: data.paths(ws, _arg(q, "host")),
    "/api/findings": lambda ws, q: data.findings(ws),
    "/api/finding": lambda ws, q: data.finding(ws, _arg(q, "id")),
    "/api/evidence": lambda ws, q: data.evidence_item(ws, _arg(q, "finding"), _arg(q, "id")),
    "/api/endpoints": lambda ws, q: data.endpoints(ws),
    "/api/drafts": lambda ws, q: data.drafts(ws),
    "/api/investigations": lambda ws, q: data.investigations(ws),
    "/api/graph": lambda ws, q: data.graph(ws, _arg(q, "host")),
    "/api/node": lambda ws, q: data.node(ws, _arg(q, "id")),
}


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self, ws: Workspace, *, token: str, host: str = "127.0.0.1", port: int = DEFAULT_PORT
    ) -> None:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError as exc:
            raise DashboardError(f"bind address must be an IP, got {host!r}") from exc
        if not loopback:
            raise DashboardError(f"refusing to bind {host}: the dashboard listens on loopback only")
        if len(token) < 16:
            raise DashboardError("dashboard token is too short")
        self.ws = ws
        self.token = token
        self.csrf = new_token()
        super().__init__((host, port), DashboardHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def origin(self) -> str:
        host = str(self.server_address[0])
        shown = f"[{host}]" if ":" in host else host
        return f"http://{shown}:{self.port}"

    @property
    def login_url(self) -> str:
        return f"{self.origin}/?t={self.token}"

    def allowed_hosts(self) -> set[str]:
        return {f"{h}:{self.port}" for h in ("127.0.0.1", "localhost", "[::1]")}

    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts()}

    def token_ok(self, value: str) -> bool:
        return hmac.compare_digest(value.encode(), self.token.encode())

    def csrf_ok(self, value: str) -> bool:
        return hmac.compare_digest(value.encode(), self.csrf.encode())


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer
    server_version = "HuntKitDashboard/1"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        log.debug("dashboard %s - " + format, self.client_address[0], *args)

    # --- responses ---------------------------------------------------------------
    def _headers(self, code: int, content_type: str, length: int) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")

    def _body(self, code: int, content_type: str, body: bytes) -> None:
        self._headers(code, content_type, len(body))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, body: Any) -> None:
        self._body(code, "application/json", json.dumps(body, default=str).encode())

    def _text(self, code: int, message: str) -> None:
        self._body(code, "text/plain; charset=utf-8", message.encode())

    # --- checks ------------------------------------------------------------------
    def _cookie(self) -> str:
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        morsel = jar.get(COOKIE)
        return morsel.value if morsel else ""

    def _guard(self) -> bool:
        if self.headers.get("Host", "").lower() not in self.server.allowed_hosts():
            self._text(421, "unexpected Host header")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in self.server.allowed_origins():
            self._text(403, "cross-origin requests are not accepted")
            return False
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site.lower() not in SAFE_FETCH_SITES:
            self._text(403, "cross-site requests are not accepted")
            return False
        return True

    # --- methods -----------------------------------------------------------------
    def do_HEAD(self) -> None:  # noqa: N802 - http.server naming
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if not self._guard():
            return
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/" and "t" in query:
            self._login(query["t"])
            return
        if not self.server.token_ok(self._cookie()):
            self._text(401, "open the URL printed by `huntkit godmode dashboard` to sign in")
            return
        if url.path == "/":
            self._body(200, STATIC["index.html"], _static("index.html"))
        elif url.path.startswith("/static/") and url.path[8:] in STATIC:
            name = url.path[8:]
            self._body(200, STATIC[name], _static(name))
        elif url.path == "/api/session":
            self._json(200, {"csrf": self.server.csrf})
        elif url.path in ROUTES:
            self._api(url.path, query)
        else:
            self._text(404, "not found")

    def _login(self, token: str) -> None:
        if not self.server.token_ok(token):
            self._text(401, "wrong dashboard token")
            return
        self.send_response(303)
        self.send_header(
            "Set-Cookie", f"{COOKIE}={self.server.token}; HttpOnly; SameSite=Strict; Path=/"
        )
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    def _api(self, path: str, query: dict[str, str]) -> None:
        try:
            self._json(200, ROUTES[path](self.server.ws, query))
        except data.NotFound as exc:
            self._json(404, {"error": f"not found: {exc}"})
        except Exception:  # never leak a traceback to the page
            log.exception("dashboard route %s failed", path)
            self._json(500, {"error": "internal error, see the terminal"})

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        # Read the body before any refusal: closing with unread data makes
        # Windows reset the connection, and the client never sees the answer.
        body = self._read_body()
        if not self._guard():
            return
        origin = (self.headers.get("Origin") or "").lower()
        if origin not in self.server.allowed_origins():
            self._text(403, "actions need the dashboard's own Origin")
            return
        if not self.server.token_ok(self._cookie()):
            self._text(401, "open the URL printed by `huntkit godmode dashboard` to sign in")
            return
        if not self.server.csrf_ok(self.headers.get(CSRF_HEADER, "")):
            self._text(403, "missing or wrong CSRF token; reload the page")
            return
        path = urlsplit(self.path).path
        if path not in actions.ACTIONS:
            self._text(404, "not found")
            return
        payload = self._payload(body)
        if payload is not None:
            self._act(path, payload)

    def _read_body(self) -> bytes | None:
        """The request body, or None when its length is missing or over the limit."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return None
        if not 0 <= length <= MAX_ACTION_BODY:
            self.close_connection = True
            return None
        self.connection.settimeout(BODY_TIMEOUT)
        try:
            return self.rfile.read(length)
        except OSError:
            self.close_connection = True
            return None

    def _payload(self, body: bytes | None) -> dict[str, Any] | None:
        kind = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if kind != "application/json":
            self._text(415, "actions take application/json")
            return None
        if body is None:
            self._text(413, f"actions need a Content-Length of at most {MAX_ACTION_BODY} bytes")
            return None
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            self._json(400, {"error": "the body must be a JSON object"})
            return None
        return payload

    def _act(self, path: str, payload: dict[str, Any]) -> None:
        try:
            self._json(200, actions.ACTIONS[path](self.server.ws, payload))
        except actions.NotLicensed as exc:
            self._json(403, {"error": str(exc)})
        except actions.ActionError as exc:
            self._json(400, {"error": str(exc)})
        except data.NotFound as exc:
            self._json(404, {"error": f"not found: {exc}"})
        except Exception:  # never leak a traceback to the page
            log.exception("dashboard action %s failed", path)
            self._json(500, {"error": "internal error, see the terminal"})

    def _refuse(self) -> None:
        self._text(405, "method not allowed")

    do_PUT = do_PATCH = do_DELETE = _refuse  # noqa: N815
