"""G4: the agent framework.

An orchestrator runs two agents over data already in the workspace: an HTTP
analyst and a hypothesis writer. Their tools are read-only, every tool call and
every model call goes through the policy gateway, workspace data reaches the
model only inside nonce-marked data blocks, and each investigation has a call
and token budget.
"""

from __future__ import annotations

from .budget import Budget, BudgetExceeded
from .llm import AgentLLM, SendRefused
from .orchestrator import Investigation, NoTraffic, run_investigation

__all__ = [
    "AgentLLM",
    "Budget",
    "BudgetExceeded",
    "Investigation",
    "NoTraffic",
    "SendRefused",
    "run_investigation",
]
