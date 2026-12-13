"""Records of the evidence store: findings, evidence items and verdicts.

A finding is a claim about one host, opened by the operator, often from a
Repeater draft. Evidence items are captured request/response pairs, redacted
before they are written. A verdict is the operator's call on the finding. The
confidence level is never stored: it is worked out from these records each
time, see ``confidence.py``.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ..traffic.redact import MASK


class EvidenceError(ValueError):
    """A finding, item or verdict is malformed or refers to nothing."""


FINDING_ID = re.compile(r"^HK-\d{4,}$")
ITEM_ID = re.compile(r"^EV-[0-9a-f]{10}$")

# What an evidence item shows.
BASELINE = "baseline"  # the request as the application expects it
TEST = "test"  # the modified request that tests the hypothesis
OBSERVATION = "observation"  # anything else worth keeping
KINDS = (BASELINE, TEST, OBSERVATION)

CONFIRMED = "confirmed"
REFUTED = "refuted"
VERDICTS = (CONFIRMED, REFUTED)

SEVERITIES = ("unrated", "info", "low", "medium", "high", "critical")

MAX_TEXT = 600
MIN_INDICATOR = 3
MAX_INDICATOR = 200


def clean_text(value: str, limit: int = MAX_TEXT) -> str:
    """One line of free text: control characters out, whitespace collapsed."""
    value = re.sub(r"[\x00-\x1f\x7f]", " ", str(value))
    return " ".join(value.split())[:limit]


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    host: str
    hypothesis: str = ""
    severity: str = "unrated"
    created: str = ""
    drafts: tuple[str, ...] = ()
    investigation: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["drafts"] = list(self.drafts)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            id=str(data["id"]),
            title=str(data.get("title", "")),
            host=str(data["host"]),
            hypothesis=str(data.get("hypothesis", "")),
            severity=str(data.get("severity", "unrated")),
            created=str(data.get("created", "")),
            drafts=tuple(str(d) for d in data.get("drafts", [])),
            investigation=str(data.get("investigation", "")),
        )


@dataclass(frozen=True)
class Item:
    """The metadata of one evidence item. Its two files sit next to it."""

    id: str
    finding: str
    kind: str
    source: str
    url: str
    method: str
    status: int | None
    captured: str
    hashes: dict[str, str] = field(default_factory=dict)  # file name -> sha256
    note: str = ""
    redactions: int = 0
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Item:
        status = data.get("status")
        return cls(
            id=str(data["id"]),
            finding=str(data["finding"]),
            kind=str(data["kind"]),
            source=str(data.get("source", "")),
            url=str(data.get("url", "")),
            method=str(data.get("method", "")),
            status=int(status) if isinstance(status, int) else None,
            captured=str(data.get("captured", "")),
            hashes={str(k): str(v) for k, v in dict(data.get("hashes", {})).items()},
            note=str(data.get("note", "")),
            redactions=int(data.get("redactions", 0)),
            truncated=bool(data.get("truncated", False)),
        )


@dataclass(frozen=True)
class Verdict:
    verdict: str
    actor: str
    at: str
    indicator: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Verdict:
        return cls(
            verdict=str(data["verdict"]),
            actor=str(data.get("actor", "")),
            at=str(data.get("at", "")),
            indicator=str(data.get("indicator", "")),
            note=str(data.get("note", "")),
        )


def check_indicator(indicator: str) -> str:
    """The text a confirmed verdict points at in the test response."""
    if "\n" in indicator or "\r" in indicator:
        raise EvidenceError("the indicator must be a single line")
    if not MIN_INDICATOR <= len(indicator) <= MAX_INDICATOR:
        raise EvidenceError(
            f"the indicator must be {MIN_INDICATOR} to {MAX_INDICATOR} characters long"
        )
    if MASK in indicator:
        raise EvidenceError("the indicator cannot point at redacted text")
    return indicator
