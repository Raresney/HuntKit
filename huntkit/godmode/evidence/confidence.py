"""Confidence levels and the criteria for each.

Confidence is separate from severity. Severity says how bad a finding would be;
confidence says how sure the stored evidence makes us that it is real. It is
never stored or set by hand: ``assess`` derives it from the evidence items and
the operator's verdict every time it is asked.

The criteria are cumulative. Each level needs everything below it:

- Low: a finding with a hypothesis and no intact evidence.
- Medium: at least one intact evidence item from the finding's host.
- High: an intact baseline item and an intact test item, with responses that
  differ in status or content.
- Confirmed: High, plus an operator verdict of "confirmed" whose indicator
  text appears in a test response and in no baseline response.

An item whose files no longer match their recorded SHA-256 counts as missing,
and the finding is flagged as tampered.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum

from ...intel.signals import VerifyState
from .model import BASELINE, CONFIRMED, REFUTED, TEST, Finding, Item, Verdict


class Confidence(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CONFIRMED = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


CRITERIA: dict[Confidence, str] = {
    Confidence.LOW: "A finding with a hypothesis and no intact evidence.",
    Confidence.MEDIUM: "At least one intact evidence item from the finding's host.",
    Confidence.HIGH: (
        "An intact baseline item and an intact test item whose responses differ "
        "in status or content."
    ),
    Confidence.CONFIRMED: (
        "High, plus an operator verdict of confirmed whose indicator appears in a "
        "test response and in no baseline response."
    ),
}


def from_verify_state(state: VerifyState) -> Confidence | None:
    """Where a Standard verify result lands. ``None`` means the signal is dead."""
    if state is VerifyState.CONFIRMED:
        return Confidence.MEDIUM
    if state is VerifyState.DEAD:
        return None
    return Confidence.LOW


@dataclass(frozen=True)
class Evidence:
    """One stored item with its files as read from disk."""

    item: Item
    request: bytes
    response: bytes

    @property
    def intact(self) -> bool:
        files = {"request.txt": self.request, "response.txt": self.response}
        return bool(self.item.hashes) and all(
            self.item.hashes.get(name) == sha256(data) for name, data in files.items()
        )

    @property
    def response_text(self) -> str:
        return self.response.decode("utf-8", "replace")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Assessment:
    confidence: Confidence
    reasons: list[str] = field(default_factory=list)
    tampered: list[str] = field(default_factory=list)
    refuted: bool = False

    @property
    def status(self) -> str:
        if self.refuted:
            return "refuted"
        if self.confidence is Confidence.CONFIRMED:
            return "confirmed"
        return "open"


def assess(finding: Finding, evidence: list[Evidence], verdict: Verdict | None) -> Assessment:
    tampered = [ev.item.id for ev in evidence if not ev.intact]
    intact = [ev for ev in evidence if ev.intact and ev.item.finding == finding.id]
    result = Assessment(Confidence.LOW, tampered=tampered)
    if tampered:
        result.reasons.append(f"files changed after capture, ignored: {', '.join(tampered)}")
    if verdict is not None and verdict.verdict == REFUTED:
        result.refuted = True
        result.reasons.append(f"refuted by {verdict.actor or 'the operator'}")

    if not intact:
        result.reasons.append("no intact evidence yet")
        return result
    result.confidence = Confidence.MEDIUM
    result.reasons.append(f"{len(intact)} intact evidence item(s)")

    baselines = [ev for ev in intact if ev.item.kind == BASELINE]
    tests = [ev for ev in intact if ev.item.kind == TEST]
    if not baselines or not tests:
        missing = [k for k, got in ((BASELINE, baselines), (TEST, tests)) if not got]
        result.reasons.append(f"for High, add a {' and a '.join(missing)} item")
        return result
    differ = any(
        t.item.status != b.item.status or t.response != b.response for t in tests for b in baselines
    )
    if not differ:
        result.reasons.append("the test responses match the baseline")
        return result
    result.confidence = Confidence.HIGH
    result.reasons.append("a test response differs from the baseline")

    if verdict is None or verdict.verdict != CONFIRMED:
        result.reasons.append("for Confirmed, record a confirmed verdict with an indicator")
        return result
    marker = verdict.indicator
    in_test = bool(marker) and any(marker in t.response_text for t in tests)
    in_base = bool(marker) and any(marker in b.response_text for b in baselines)
    if in_test and not in_base:
        result.confidence = Confidence.CONFIRMED
        result.reasons.append(f"indicator {marker!r} is in a test response and in no baseline")
    elif not in_test:
        result.reasons.append(f"indicator {marker!r} is not in any test response")
    else:
        result.reasons.append(f"indicator {marker!r} is also in a baseline response")
    return result
