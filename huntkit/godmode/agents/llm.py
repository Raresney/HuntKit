"""Model calls for agents, cleared by the policy gateway one by one.

Each call is ``ai.local_send`` (R0) for a local provider or ``ai.cloud_send``
(R2) for a cloud one, the same actions the advisor uses. For a cloud provider
the operator agrees once per investigation; the client then grants a
single-use approval bound to the exact payload before each send and revokes it
afterwards, so every send is still its own audited decision.
"""

from __future__ import annotations

import hashlib

from ...ai.providers import OllamaProvider, Provider
from ...core.config import Config
from ...policy import ActionRequest, Gateway
from .budget import Budget
from .local import NUM_CTX, ollama_chat

APPROVAL_TTL = 120.0


class SendRefused(RuntimeError):
    """The gateway refused a model call. Nothing was sent."""


class ModelCallFailed(RuntimeError):
    """The model call was cleared but failed (timeout, server down, empty reply)."""


class AgentLLM:
    def __init__(
        self,
        provider: Provider,
        config: Config,
        gateway: Gateway,
        budget: Budget,
        *,
        model: str,
        cloud_consent: bool = False,
        num_ctx: int = NUM_CTX,
    ) -> None:
        self.provider = provider
        self.config = config
        self.gateway = gateway
        self.budget = budget
        self.model = model
        self.cloud_consent = cloud_consent
        self.num_ctx = num_ctx

    @property
    def endpoint(self) -> str:
        return self.provider.endpoint_host(self.config)

    def complete(self, actor: str, system: str, prompt: str) -> str:
        self.budget.check()
        request = ActionRequest(
            actor,
            "ai.local_send" if self.provider.is_local else "ai.cloud_send",
            self.endpoint,
            {
                "provider": self.provider.name,
                "model": self.model,
                "payload_sha256": hashlib.sha256((system + "\0" + prompt).encode()).hexdigest(),
            },
        )
        if not self.provider.is_local and self.cloud_consent:
            self.gateway.approvals.grant(
                request.action, request.target, request.params, ttl=APPROVAL_TTL
            )
        decision = self.gateway.check(request)
        if not decision.allowed:
            raise SendRefused(f"model call refused: {decision.reason}")
        try:
            reply = self._send(system, prompt)
        except Exception as exc:
            self.gateway.report(request, "error")
            raise ModelCallFailed(f"model call failed: {exc}") from exc
        finally:
            if decision.approval_id:
                self.gateway.approvals.revoke(decision.approval_id)
        self.gateway.report(request, "sent")
        self.budget.charge(system, prompt, reply)
        return reply

    def _send(self, system: str, prompt: str) -> str:
        if isinstance(self.provider, OllamaProvider):
            return ollama_chat(self.config, self.model, system, prompt, num_ctx=self.num_ctx)
        return self.provider.complete(system, prompt, model=self.model, config=self.config)
