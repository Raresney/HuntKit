"""The action gateway: every active step asks it first.

A caller describes what it wants to do as an :class:`ActionRequest` and gets a
:class:`PolicyDecision` back. The checks run in a fixed order and the first
failure decides:

  1. scope       the target must be in the program scope (skipped for the
                 few actions whose target is not a program asset)
  2. permission  the engagement file must permit the action
  3. rate limit  the engagement's per-minute cap for the action is not used up
  4. risk        the action must be known and at or below the engagement's
                 max_risk; R3 is refused unless enabled
  5. approval    R2 needs a live approval for this exact request

Without an engagement file, checks 2 and 3 always pass and max_risk is R3.
Each decision, and each outcome a caller reports back, goes to the audit log.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .approvals import ApprovalStore, fingerprint
from .audit import AuditLog
from .engagement import Engagement
from .risk import ACTION_RISK, Risk, UnknownAction, is_scoped, risk_for
from .scope import Scope


@dataclass(frozen=True)
class ActionRequest:
    actor: str
    action: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    risk: Risk | None = None
    approval_id: str | None = None


class Gateway:
    def __init__(
        self,
        scope: Scope,
        *,
        engagement: str = "",
        audit: AuditLog | None = None,
        approvals: ApprovalStore | None = None,
        allow_destructive: bool = False,
        risks: dict[str, Risk] | None = None,
        policy: Engagement | None = None,
        broken: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``broken`` carries an engagement-file error: every check then fails."""
        self.scope = scope
        self.policy = policy if policy is not None else Engagement()
        self.broken = broken
        self._clock = clock
        self._recent: dict[str, deque[float]] = {}
        self.engagement = engagement
        self.audit = audit
        self.approvals = approvals if approvals is not None else ApprovalStore()
        self.allow_destructive = allow_destructive
        self._risks = ACTION_RISK if risks is None else risks

    def check(self, request: ActionRequest) -> PolicyDecision:
        decision = self._decide(request)
        self._log_decision(request, decision)
        return decision

    def allows(self, request: ActionRequest) -> bool:
        return self.check(request).allowed

    def authorizer(
        self, actor: str, action: str, *, audit_allowed: bool = True
    ) -> Callable[[str], bool]:
        """A per-target check for bulk target selection.

        Each distinct target is decided once and the answer is reused, so a
        host behind a thousand URLs costs one decision and one audit line.
        With ``audit_allowed=False`` only refusals reach the audit log; that
        is for offline steps whose allowed results are already on disk.
        """
        cache: dict[str, bool] = {}

        def check(target: str) -> bool:
            if target not in cache:
                request = ActionRequest(actor, action, target)
                decision = self._decide(request)
                if audit_allowed or not decision.allowed:
                    self._log_decision(request, decision)
                cache[target] = decision.allowed
            return cache[target]

        return check

    def report(self, request: ActionRequest, outcome: str, evidence_id: str | None = None) -> None:
        """Record what happened after an allowed action ran."""
        self._log("outcome", request, outcome=outcome, evidence_id=evidence_id)

    def _decide(self, request: ActionRequest) -> PolicyDecision:
        decision = self._evaluate(request)
        if decision.allowed and request.action in self.policy.per_minute:
            self._recent.setdefault(request.action, deque()).append(self._clock())
        return decision

    def _rate_exceeded(self, action: str) -> bool:
        limit = self.policy.per_minute.get(action)
        if limit is None:
            return False
        window = self._recent.setdefault(action, deque())
        cutoff = self._clock() - 60.0
        while window and window[0] <= cutoff:
            window.popleft()
        return len(window) >= limit

    def _evaluate(self, request: ActionRequest) -> PolicyDecision:
        if self.broken is not None:
            return PolicyDecision(False, f"invalid engagement file: {self.broken}")
        if is_scoped(request.action) and not self.scope.allows(request.target):
            return PolicyDecision(False, "out of scope")
        if not self.policy.permits(request.action):
            return PolicyDecision(False, "not permitted by engagement")
        if self._rate_exceeded(request.action):
            return PolicyDecision(False, "rate limit")
        try:
            risk = risk_for(request.action, self._risks)
        except UnknownAction:
            return PolicyDecision(False, "unknown action")
        if risk > self.policy.max_risk:
            return PolicyDecision(
                False, f"above engagement max_risk {self.policy.max_risk.name}", risk
            )
        if risk is Risk.R3 and not self.allow_destructive:
            return PolicyDecision(False, "destructive actions are disabled", risk)
        if risk is Risk.R2:
            fp = fingerprint(request.action, request.target, request.params)
            approval = self.approvals.match(fp)
            if approval is None:
                return PolicyDecision(False, "needs approval", risk)
            return PolicyDecision(True, "approved", risk, approval.id)
        return PolicyDecision(True, "allowed", risk)

    def _log_decision(self, request: ActionRequest, decision: PolicyDecision) -> None:
        self._log(
            "decision",
            request,
            allowed=decision.allowed,
            reason=decision.reason,
            risk=None if decision.risk is None else decision.risk.name,
            approval_id=decision.approval_id,
        )

    def _log(self, kind: str, request: ActionRequest, **fields: Any) -> None:
        if self.audit is None:
            return
        self.audit.write(
            kind,
            actor=request.actor,
            engagement=self.engagement,
            authorization=self.policy.authorization or None,
            action=request.action,
            target=request.target,
            params_fp=fingerprint(request.action, request.target, request.params),
            **fields,
        )
