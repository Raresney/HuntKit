"""Redaction applied at import, before anything is written to disk.

Three layers, each counted so the operator can see how much was masked:

1. Credential headers keep their name (and an auth scheme or cookie names)
   but lose their values.
2. Parameters whose name looks like a credential lose their value.
3. Any remaining text is run through the core secret catalog, and each match
   is replaced in place.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ...secrets.patterns import SECRET_PATTERNS, SecretPattern, shannon_entropy

MASK = "[REDACTED]"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
    }
)

# Substrings that mark a parameter name as a credential. "auth" alone is left
# out on purpose: it would also hit "author".
_SENSITIVE_NAME = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|session|sessid|"
    r"jwt|csrf|xsrf|otp|code_verifier|access[_-]?key|private[_-]?key|"
    r"signature|client_assertion|authorization|auth_?code",
    re.IGNORECASE,
)


@dataclass
class Counter:
    """How many values one import masked."""

    count: int = 0

    def add(self, n: int = 1) -> None:
        self.count += n


def is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))


def _replacer(pat: SecretPattern, counter: Counter | None) -> Callable[[re.Match[str]], str]:
    def _sub(m: re.Match[str]) -> str:
        value = m.group(pat.group)
        if pat.min_entropy and shannon_entropy(value) < pat.min_entropy:
            return m.group(0)
        if counter is not None:
            counter.add()
        start = m.start(pat.group) - m.start(0)
        end = m.end(pat.group) - m.start(0)
        whole = m.group(0)
        return whole[:start] + MASK + whole[end:]

    return _sub


def scrub_text(text: str, counter: Counter | None = None) -> str:
    """Replace every secret-catalog match in ``text`` with the mask."""
    if not text:
        return text
    for pat in SECRET_PATTERNS:
        text = pat.regex.sub(_replacer(pat, counter), text)
    return text


def redact_cookie_value(header: str, counter: Counter | None = None) -> str:
    """``a=1; b=2`` becomes ``a=[REDACTED]; b=[REDACTED]``; names are kept."""
    parts = []
    for piece in header.split(";"):
        name, sep, _ = piece.strip().partition("=")
        if sep:
            parts.append(f"{name}={MASK}")
            if counter is not None:
                counter.add()
        elif name:
            parts.append(name)
    return "; ".join(parts)


def redact_set_cookie(header: str, counter: Counter | None = None) -> str:
    """Mask only the cookie value; keep the attributes (Path, Secure, ...)."""
    first, sep, rest = header.partition(";")
    name, eq, _ = first.strip().partition("=")
    if not eq:
        return header
    if counter is not None:
        counter.add()
    return f"{name}={MASK}{sep}{rest}"


def redact_header(name: str, value: str, counter: Counter | None = None) -> str:
    lower = name.lower()
    if lower == "cookie":
        return redact_cookie_value(value, counter)
    if lower == "set-cookie":
        return redact_set_cookie(value, counter)
    if lower in SENSITIVE_HEADERS:
        if counter is not None:
            counter.add()
        scheme, space, _ = value.partition(" ")
        if space and lower in ("authorization", "proxy-authorization"):
            return f"{scheme} {MASK}"
        return MASK
    return scrub_text(value, counter)


def redact_value(name: str, value: str, counter: Counter | None = None) -> str:
    """Mask a parameter value when its name or content looks like a secret."""
    if value and is_sensitive_name(name):
        if counter is not None:
            counter.add()
        return MASK
    return scrub_text(value, counter)
