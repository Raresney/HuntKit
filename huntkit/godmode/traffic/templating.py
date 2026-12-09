"""Collapse concrete paths into endpoint templates.

``/api/users/1042/orders/7f3c...`` and ``/api/users/77/orders/9a1b...`` are the
same endpoint. Each path segment is checked against ``SEGMENT_RULES`` in order;
the first match replaces the segment with a placeholder such as ``{int}``.
Add a row to recognize a new kind of identifier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SegmentRule:
    kind: str
    regex: re.Pattern[str]


SEGMENT_RULES: tuple[SegmentRule, ...] = (
    SegmentRule("int", re.compile(r"^\d+$")),
    SegmentRule(
        "uuid",
        re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I),
    ),
    SegmentRule("date", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    SegmentRule("email", re.compile(r"^[^@/\s]+@[^@/\s]+\.[a-z]{2,}$", re.I)),
    SegmentRule("hex", re.compile(r"^[0-9a-f]{16,}$", re.I)),
    # Long opaque tokens: letters and digits mixed, at least 20 chars.
    SegmentRule(
        "token",
        re.compile(r"^(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{20,}$"),
    ),
)


@dataclass(frozen=True)
class PathVar:
    index: int  # position of the segment in the path
    kind: str
    name: str  # derived from the preceding literal segment
    value: str


def classify_segment(segment: str) -> str | None:
    for rule in SEGMENT_RULES:
        if rule.regex.match(segment):
            return rule.kind
    return None


def template_path(path: str) -> tuple[str, tuple[PathVar, ...]]:
    """Return the templated path and the variables it replaced."""
    segments = path.split("/")
    out: list[str] = []
    found: list[PathVar] = []
    previous = ""
    for i, seg in enumerate(segments):
        kind = classify_segment(seg) if seg else None
        if kind is None:
            out.append(seg)
            if seg:
                previous = seg
            continue
        out.append("{" + kind + "}")
        name = f"{previous}_{kind}" if previous else f"segment{i}_{kind}"
        found.append(PathVar(i, kind, name, seg))
    templated = "/".join(out) or "/"
    return templated, tuple(found)
