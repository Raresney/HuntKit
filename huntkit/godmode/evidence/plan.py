"""Test plans: the manual checks that would confirm or refute a finding.

A plan is a short list of steps. Each step says what to send by hand, what
response would support the hypothesis, what would refute it, and which kind of
evidence it produces. A new plan is a generic skeleton: a baseline step, one
test step per Repeater draft linked to the finding (or one open test step),
and, when a playbook is named, one step per item of that playbook's detection
checklist. Playbook steps point at the public knowledge base by id and index;
their text is read from there, not copied.

A plan is guidance. It never changes a finding's confidence: a step is marked
done when the operator links evidence to it, and confidence still comes from
that evidence (see ``confidence.py``). HuntKit sends nothing; the operator runs
every step from Burp.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace
from typing import Any

from ...knowledge.playbooks import get_playbook
from ..drafts.model import Draft
from .model import BASELINE, KINDS, OBSERVATION, TEST, EvidenceError, Finding, clean_text

TODO = "todo"
DONE = "done"
SKIPPED = "skipped"
STEP_STATUSES = (TODO, DONE, SKIPPED)

MAX_STEPS = 12

BASELINE_ACTION = (
    "Send the request as the application expects it, with your own "
    "session, and keep the response as the baseline."
)


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    kind: str
    action: str = ""
    expect: str = ""
    refute: str = ""
    draft: str = ""
    playbook: str = ""
    check: int = -1  # index into the playbook's detection checklist
    status: str = TODO
    evidence: tuple[str, ...] = ()
    note: str = ""

    @property
    def guidance(self) -> str:
        """The action, or the playbook checklist item the step points at."""
        if self.action:
            return self.action
        book = get_playbook(self.playbook) if self.playbook else None
        if book is not None and 0 <= self.check < len(book.detection):
            return f"{book.title} check {self.check + 1}: {book.detection[self.check]}"
        return ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["evidence"] = list(self.evidence)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Step:
        return cls(
            id=str(data["id"]),
            title=str(data.get("title", "")),
            kind=str(data.get("kind", OBSERVATION)),
            action=str(data.get("action", "")),
            expect=str(data.get("expect", "")),
            refute=str(data.get("refute", "")),
            draft=str(data.get("draft", "")),
            playbook=str(data.get("playbook", "")),
            check=int(data.get("check", -1)),
            status=str(data.get("status", TODO)),
            evidence=tuple(str(e) for e in data.get("evidence", [])),
            note=str(data.get("note", "")),
        )


@dataclass(frozen=True)
class Plan:
    finding: str
    created: str
    playbook: str = ""
    steps: tuple[Step, ...] = ()
    author: str = ""  # who wrote the plan: the operator, or the planner agent

    @property
    def progress(self) -> tuple[int, int]:
        """(finished, total); skipped steps count as finished."""
        finished = sum(1 for s in self.steps if s.status in (DONE, SKIPPED))
        return finished, len(self.steps)

    @property
    def started(self) -> bool:
        return any(s.status != TODO or s.evidence for s in self.steps)

    def step(self, step_id: str) -> Step:
        key = step_id.strip().upper()
        for s in self.steps:
            if s.id == key:
                return s
        raise EvidenceError(f"no step {step_id} in the plan for {self.finding}")

    def with_step(self, step: Step) -> Plan:
        return replace(self, steps=tuple(step if s.id == step.id else s for s in self.steps))

    def add(self, *, title: str, kind: str, action: str, expect: str, refute: str) -> Plan:
        if len(self.steps) >= MAX_STEPS:
            raise EvidenceError(f"a plan has at most {MAX_STEPS} steps")
        step = make_step(
            len(self.steps) + 1, title=title, kind=kind, action=action, expect=expect, refute=refute
        )
        return replace(self, steps=(*self.steps, step))

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": self.finding,
            "created": self.created,
            "playbook": self.playbook,
            "author": self.author,
            "steps": [s.to_dict() for s in self.steps],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Plan:
        return cls(
            finding=str(data["finding"]),
            created=str(data.get("created", "")),
            playbook=str(data.get("playbook", "")),
            steps=tuple(Step.from_dict(s) for s in data.get("steps", [])),
            author=str(data.get("author", "")),
        )


def make_step(
    number: int,
    *,
    title: str,
    kind: str,
    action: str = "",
    expect: str = "",
    refute: str = "",
    draft: str = "",
    playbook: str = "",
    check: int = -1,
) -> Step:
    if kind not in KINDS:
        raise EvidenceError(f"unknown kind {kind!r} (choose: {', '.join(KINDS)})")
    return Step(
        id=f"S{number}",
        title=clean_text(title, 120) or "untitled",
        kind=kind,
        action=clean_text(action),
        expect=clean_text(expect),
        refute=clean_text(refute),
        draft=draft,
        playbook=playbook,
        check=check,
    )


def new_plan(
    finding: Finding, drafts: Iterable[Draft], *, playbook: str = "", created: str = ""
) -> Plan:
    """The skeleton plan for a finding. Its content is filled in by the operator."""
    book = None
    if playbook:
        book = get_playbook(playbook)
        if book is None:
            raise EvidenceError(f"no playbook {playbook!r} (see `huntkit playbook`)")
    rows: list[dict[str, Any]] = [
        {
            "title": "Baseline",
            "kind": BASELINE,
            "action": BASELINE_ACTION,
        }
    ]
    linked = list(drafts)
    for draft in linked:
        rows.append(
            {
                "title": draft.title,
                "kind": TEST,
                "action": f"Send draft {draft.id} from Repeater.",
                "expect": draft.expect,
                "draft": draft.id,
            }
        )
    if not linked:
        rows.append(
            {
                "title": "Test",
                "kind": TEST,
                "action": finding.hypothesis or "Describe the request that tests the finding.",
            }
        )
    if book is not None:
        for i, _ in enumerate(book.detection):
            rows.append(
                {
                    "title": f"{book.title} check {i + 1}",
                    "kind": OBSERVATION,
                    "playbook": book.id,
                    "check": i,
                }
            )
    rows = rows[:MAX_STEPS]
    steps = tuple(make_step(n, **row) for n, row in enumerate(rows, start=1))
    return Plan(finding=finding.id, created=created, playbook=book.id if book else "", steps=steps)
