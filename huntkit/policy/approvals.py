"""Approvals bound to one exact request.

An approval covers a single action, target, and parameter set, and it expires.
Changing any of the three means the approval no longer matches. This is the
cloud-advisor gate from ``huntkit.ai.advisor`` made general.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

DEFAULT_TTL = 15 * 60.0  # seconds


def fingerprint(action: str, target: str, params: dict[str, Any]) -> str:
    blob = json.dumps([action, target, params], sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Approval:
    id: str
    fingerprint: str
    expires: float


@dataclass
class ApprovalStore:
    clock: Callable[[], float] = time.time
    _items: dict[str, Approval] = field(default_factory=dict)

    def grant(
        self, action: str, target: str, params: dict[str, Any], *, ttl: float = DEFAULT_TTL
    ) -> Approval:
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        approval = Approval(
            id="ap-" + secrets.token_hex(6),
            fingerprint=fingerprint(action, target, params),
            expires=self.clock() + ttl,
        )
        self._items[approval.id] = approval
        return approval

    def revoke(self, approval_id: str) -> None:
        self._items.pop(approval_id, None)

    def match(self, fp: str) -> Approval | None:
        """The live approval for this fingerprint, if any. Expired ones are dropped."""
        now = self.clock()
        for approval in list(self._items.values()):
            if approval.expires <= now:
                del self._items[approval.id]
            elif approval.fingerprint == fp:
                return approval
        return None
