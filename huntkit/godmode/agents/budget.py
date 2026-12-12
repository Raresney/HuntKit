"""Per-investigation limits on model calls and tokens.

Providers return text only, so tokens are estimated at four characters per
token over the system prompt, the prompt and the reply. The estimate is meant
for stopping a runaway loop and for comparing runs, not for billing.
"""

from __future__ import annotations

from dataclasses import dataclass


class BudgetExceeded(RuntimeError):
    """The investigation used up its call or token allowance."""


def estimate_tokens(*texts: str) -> int:
    return sum(len(t) for t in texts) // 4 + 1


@dataclass
class Budget:
    max_calls: int = 24
    max_tokens: int = 200_000
    calls: int = 0
    tokens: int = 0

    def check(self) -> None:
        """Raise before a call that the budget no longer allows."""
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"call budget of {self.max_calls} used up")
        if self.tokens >= self.max_tokens:
            raise BudgetExceeded(f"token budget of {self.max_tokens} used up")

    def charge(self, *texts: str) -> None:
        self.calls += 1
        self.tokens += estimate_tokens(*texts)

    def to_dict(self) -> dict[str, int]:
        return {
            "calls": self.calls,
            "max_calls": self.max_calls,
            "tokens_estimated": self.tokens,
            "max_tokens": self.max_tokens,
        }
