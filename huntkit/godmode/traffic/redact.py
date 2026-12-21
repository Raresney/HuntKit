"""Redaction applied at import, before anything is written to disk.

Three layers, each counted so the operator can see how much was masked:

1. Credential headers keep their name (and an auth scheme or cookie names)
   but lose their values.
2. Parameters whose name looks like a credential lose their value.
3. Any remaining text is run through the core secret catalog and an email
   pattern, and each match is replaced in place.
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

# Email addresses are personal data. They ride in headers like X-User-Email,
# in login bodies and in responses, so they are masked wherever text is scrubbed
# to keep them off the wire to any model.
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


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


def _mask_emails(text: str, counter: Counter | None) -> str:
    def _sub(_m: re.Match[str]) -> str:
        if counter is not None:
            counter.add()
        return MASK

    return _EMAIL.sub(_sub, text)


def scrub_text(text: str, counter: Counter | None = None, *, mask_email: bool = True) -> str:
    """Replace every secret-catalog match, and any email address, with the mask.

    ``mask_email`` is off for a kept response body: an address leaked there is
    the evidence an IDOR or access-control finding turns on, and the operator
    points the confirming indicator at it.
    """
    if not text:
        return text
    for pat in SECRET_PATTERNS:
        text = pat.regex.sub(_replacer(pat, counter), text)
    return _mask_emails(text, counter) if mask_email else text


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


# A JSON string member: "key": "value". Keys are short; values may hold escapes.
_JSON_MEMBER = re.compile(r'"([^"\\]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
_INPUT_TAG = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR_NAME = re.compile(r"""\bname\s*=\s*["']([^"']{1,64})["']""", re.IGNORECASE)
_ATTR_VALUE = re.compile(r"""(\bvalue\s*=\s*)(["'])([^"']*)\2""", re.IGNORECASE)


def _json_member(counter: Counter | None) -> Callable[[re.Match[str]], str]:
    def _sub(m: re.Match[str]) -> str:
        if not m.group(3) or not is_sensitive_name(m.group(1)):
            return m.group(0)
        if counter is not None:
            counter.add()
        return f'"{m.group(1)}"{m.group(2)}"{MASK}"'

    return _sub


def _input_tag(counter: Counter | None) -> Callable[[re.Match[str]], str]:
    def _sub(m: re.Match[str]) -> str:
        tag = m.group(0)
        name = _ATTR_NAME.search(tag)
        value = _ATTR_VALUE.search(tag)
        if not name or not value or not value.group(3) or not is_sensitive_name(name.group(1)):
            return tag
        if counter is not None:
            counter.add()
        return tag[: value.start(3)] + MASK + tag[value.end(3) :]

    return _sub


def scrub_body(text: str, counter: Counter | None = None) -> str:
    """Redact a response body kept as evidence.

    On top of the secret catalog it masks JSON string members and HTML form
    inputs whose name looks like a credential, such as ``"access_token"`` or a
    hidden ``csrf_token`` field. Email addresses are kept here, unlike on a
    traffic import: a leaked address is the proof an access-control finding
    rests on. Bodies are otherwise kept as they came.
    """
    if not text:
        return text
    text = _JSON_MEMBER.sub(_json_member(counter), text)
    text = _INPUT_TAG.sub(_input_tag(counter), text)
    return scrub_text(text, counter, mask_email=False)
