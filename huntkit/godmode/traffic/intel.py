"""Endpoint inventory and parameter intelligence over imported exchanges.

Pure and offline. ``build_endpoints`` groups exchanges by method, origin and
templated path. ``param_hints`` checks each parameter against ``PARAM_RULES``
and says which bug class it is worth testing for, the same "add a row, not a
branch" catalog style the core intel engine uses.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .model import COOKIE, PATH, Exchange
from .redact import MASK
from .templating import template_path

# Sample values kept per parameter for display.
MAX_SAMPLES = 3

_INT = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_URLISH = re.compile(r"^(https?:)?//|^https?%3A", re.I)
_PATHISH = re.compile(
    r"(^|/)\.\.(/|$)|^/[\w.\-/]+$|^[\w\-./]+\.(php|aspx?|jsp|html?|txt|xml|json|conf|ini|log|pdf|ya?ml)$",
    re.I,
)


@dataclass(frozen=True)
class ParamRule:
    hint: str  # a bug class; matches a playbook id where one exists
    reason: str
    name: re.Pattern[str] | None = None
    value: re.Pattern[str] | None = None
    reflected: bool = False


def _n(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


PARAM_RULES: tuple[ParamRule, ...] = (
    ParamRule(
        "idor",
        "object identifier",
        # case-insensitive names, plus camelCase "userId" (case-sensitive "Id")
        name=re.compile(
            r"(?i:(^|[._\[-])(id|uid|uuid|guid|pk|oid)$|(user|account|order|invoice|doc|"
            r"document|file|profile|customer|org|team|project|message|ticket)_?(id|no|num)?$)|"
            r"[a-z]Id$"
        ),
    ),
    ParamRule(
        "idor", "numeric or UUID value", value=re.compile(rf"{_INT.pattern}|{_UUID.pattern}", re.I)
    ),
    ParamRule(
        "ssrf",
        "takes a URL or host",
        name=_n(
            r"(^|[._-])(url|uri|link|src|source|dest|destination|target|feed|host|"
            r"domain|callback|webhook|proxy|image|img|fetch|endpoint|site)$"
        ),
    ),
    ParamRule("ssrf", "value is a URL", value=_URLISH),
    ParamRule(
        "open-redirect",
        "redirect target",
        name=_n(
            r"^(next|redirect|redirect_?ur[il]|return|return_?to|return_?url|"
            r"continue|goto|r|ru|forward|back|success_?url|cancel_?url)$"
        ),
    ),
    ParamRule(
        "lfi",
        "names a file or path",
        name=_n(
            r"(^|[._-])(file|filename|path|filepath|folder|dir|document|include|"
            r"template|load|download)$"
        ),
    ),
    ParamRule("lfi", "value looks like a path", value=_PATHISH),
    ParamRule(
        "sqli",
        "feeds a query clause",
        name=_n(
            r"^(sort|sort_?by|order|order_?by|column|col|filter|where|fields|"
            r"group_?by|search|query|q)$"
        ),
    ),
    ParamRule("xss", "value reflected in the response", reflected=True),
    ParamRule(
        "ssti",
        "template input",
        name=_n(r"^(template|tpl|layout|theme|render|preview|message_?template)$"),
    ),
)


@dataclass
class ParamStat:
    name: str
    locations: set[str] = field(default_factory=set)
    samples: list[str] = field(default_factory=list)
    reflected: bool = False
    seen: int = 0

    def add(self, location: str, value: str, reflected: bool) -> None:
        self.locations.add(location)
        self.seen += 1
        self.reflected = self.reflected or reflected
        if value and value not in self.samples and len(self.samples) < MAX_SAMPLES:
            self.samples.append(value)


@dataclass
class Endpoint:
    method: str
    origin: str
    template: str
    hits: int = 0
    statuses: set[int] = field(default_factory=set)
    mimes: set[str] = field(default_factory=set)
    params: dict[str, ParamStat] = field(default_factory=dict)
    example: str = ""
    # True once any captured request to this endpoint carried a credential
    # (an Authorization or Cookie header, or a cookie parameter). An endpoint
    # that never saw one is public: there is no session to escalate against.
    authed: bool = False

    @property
    def key(self) -> str:
        return f"{self.method} {self.origin}{self.template}"

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "origin": self.origin,
            "template": self.template,
            "hits": self.hits,
            "statuses": sorted(self.statuses),
            "mimes": sorted(self.mimes),
            "example": self.example,
            "authed": self.authed,
            "params": [
                {
                    "name": p.name,
                    "locations": sorted(p.locations),
                    "samples": p.samples,
                    "reflected": p.reflected,
                    "seen": p.seen,
                    "hints": [h.hint for h in hints_for(p)],
                }
                for p in sorted(self.params.values(), key=lambda p: p.name)
            ],
        }


_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie"})


def _has_credentials(ex: Exchange) -> bool:
    """Whether this request carried a credential. Values are redacted by import,
    so the header or cookie parameter being present at all is the signal."""
    if any(name.lower() in _CREDENTIAL_HEADERS and value for name, value in ex.request_headers):
        return True
    return any(p.location == COOKIE for p in ex.params)


def build_endpoints(exchanges: Iterable[Exchange]) -> list[Endpoint]:
    endpoints: dict[str, Endpoint] = {}
    # Sorting by id makes the inventory independent of import order.
    for ex in sorted(exchanges, key=lambda e: e.id):
        template, path_vars = template_path(ex.path)
        ep = Endpoint(ex.method, ex.origin, template)
        ep = endpoints.setdefault(ep.key, ep)
        ep.hits += 1
        ep.authed = ep.authed or _has_credentials(ex)
        if ex.status is not None:
            ep.statuses.add(ex.status)
        if ex.mime:
            ep.mimes.add(ex.mime)
        ep.example = ep.example or ex.url
        reflected = set(ex.reflected)
        for var in path_vars:
            stat = ep.params.setdefault(var.name, ParamStat(var.name))
            stat.add(PATH, var.value, False)
        for p in ex.params:
            stat = ep.params.setdefault(p.name, ParamStat(p.name))
            stat.add(p.location, p.value, p.name in reflected)
    return sorted(endpoints.values(), key=lambda e: (e.origin, e.template, e.method))


def _rule_matches(rule: ParamRule, stat: ParamStat) -> bool:
    if rule.reflected:
        return stat.reflected
    if rule.name is not None:
        return bool(rule.name.search(stat.name))
    if rule.value is not None:
        values = [s for s in stat.samples if s and MASK not in s]
        return bool(values) and all(rule.value.search(v) for v in values)
    return False


def hints_for(stat: ParamStat) -> list[ParamRule]:
    """Rules that fire for a parameter, at most one per bug class.

    A parameter seen only in cookies gets no hint: its values are masked and
    its name is usually a session or preference key.
    """
    if stat.locations == {COOKIE}:
        return []
    out: list[ParamRule] = []
    seen: set[str] = set()
    for rule in PARAM_RULES:
        if rule.hint not in seen and _rule_matches(rule, stat):
            out.append(rule)
            seen.add(rule.hint)
    return out


@dataclass(frozen=True)
class ParamFinding:
    endpoint: str
    param: str
    locations: tuple[str, ...]
    hint: str
    reason: str
    sample: str


def param_findings(endpoints: Iterable[Endpoint], hint: str | None = None) -> list[ParamFinding]:
    out: list[ParamFinding] = []
    for ep in endpoints:
        for stat in sorted(ep.params.values(), key=lambda p: p.name):
            for rule in hints_for(stat):
                if hint and rule.hint != hint:
                    continue
                out.append(
                    ParamFinding(
                        endpoint=ep.key,
                        param=stat.name,
                        locations=tuple(sorted(stat.locations)),
                        hint=rule.hint,
                        reason=rule.reason,
                        sample=stat.samples[0] if stat.samples else "",
                    )
                )
    return out


def known_hints() -> list[str]:
    return sorted({r.hint for r in PARAM_RULES})
