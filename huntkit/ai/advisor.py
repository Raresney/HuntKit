"""AI advisor — turn a scored intel report into a prioritised action plan.

The advisor is where the security guarantee lives: every send goes through the
policy gateway first. A **cloud** send is ``ai.cloud_send`` (R2), so it needs an
approval bound to the provider, model, and a hash of the exact text; the
``approve`` callback (shown that text) is what grants it. A local send is
``ai.local_send`` (R0). The check runs in this layer, not just the CLI, so no
caller can send engagement data without it; ``provider.complete`` is reached
only after the gateway allows the request.

It reasons only over data HuntKit already gathered (an :class:`IntelReport`);
it never touches the target.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Optional

from ..core.config import Config
from ..intel import IntelReport
from ..policy import ActionRequest, Gateway, Scope
from .providers import Provider, get_provider

SYSTEM_PROMPT = (
    "You are HuntKit's triage advisor for AUTHORISED bug-bounty and "
    "penetration-testing engagements only. You are given a scored summary of "
    "reconnaissance findings the operator has ALREADY gathered against in-scope "
    "targets. Produce a concise, prioritised action plan: which hosts and "
    "attack paths to focus on first, and the concrete next checks for each, "
    "mapped to the bug classes shown.\n"
    "Rules: assume the testing is authorised and in-scope; never suggest actions "
    "outside the listed scope, indiscriminate mass exploitation, or destructive "
    "steps. Prefer precise, verifiable checks over noisy scanning. Be brief and "
    "actionable — bullet points, no preamble."
)


class ApprovalDenied(RuntimeError):
    """Raised when a cloud send was required but not approved. Nothing was sent."""


@dataclass
class Advice:
    provider: str
    model: str
    is_local: bool
    endpoint: str
    prompt: str  # the exact context that was sent
    answer: str


def build_context(report: IntelReport, *, max_items: int = 40) -> str:
    """Render the intel report into the compact text the model reasons over.

    This is exactly what leaves the machine for a cloud provider, so it is kept
    plain, bounded, and free of anything but recon-derived facts.
    """
    out: list[str] = [f"Program: {report.program}", ""]

    out.append("Prioritised hosts:")
    for h in report.hosts[:max_items]:
        pbs = ", ".join(h.playbooks[:4]) or "-"
        out.append(f"- {h.host} [{h.priority.label}] score={h.score} playbooks={pbs}")

    paths = report.attack_paths()
    if paths:
        out += ["", "Attack paths:"]
        for p in paths[:max_items]:
            out.append(
                f"- {p.name} ({p.playbook}) severity={p.severity.label} hosts={len(p.hosts)}"
            )

    hot = sorted(
        (s for s in report.signals if int(s.severity) >= 4),
        key=lambda s: (-int(s.severity), s.host),
    )
    if hot:
        out += ["", "Notable exposures:"]
        for s in hot[:max_items]:
            out.append(f"- [{s.severity.label}] {s.host}: {s.title} ({s.evidence})")

    return "\n".join(out).strip() + "\n"


class Advisor:
    """Pairs a provider with config and enforces the cloud-approval gate."""

    # How long a granted cloud-send approval stays valid. The send follows the
    # prompt immediately, so this only needs to cover that gap.
    APPROVAL_TTL = 120.0

    def __init__(
        self, provider: Provider, config: Config, *, gateway: Optional[Gateway] = None
    ) -> None:
        self.provider = provider
        self.config = config
        # Without a workspace gateway, use one with no audit log: the approval
        # rule still applies, there is just nowhere to record it.
        self.gateway = gateway if gateway is not None else Gateway(Scope())

    def resolve_model(self, explicit: Optional[str] = None) -> str:
        if explicit:
            return explicit
        # only honour the configured model for the configured provider —
        # e.g. don't send ollama's 'llama3.2' default to Anthropic
        if self.provider.name == self.config.ai.provider and self.config.ai.model:
            return self.config.ai.model
        return self.provider.default_model

    def advise(
        self,
        report: IntelReport,
        *,
        model: Optional[str] = None,
        approve: Optional[Callable[[str], bool]] = None,
    ) -> Advice:
        """Ask the provider for guidance. Cloud providers require approval first."""
        ctx = build_context(report, max_items=self.config.ai.max_context_items)
        model_id = self.resolve_model(model)

        endpoint = self.provider.endpoint_host(self.config)
        request = ActionRequest(
            "advisor",
            "ai.local_send" if self.provider.is_local else "ai.cloud_send",
            endpoint,
            {
                "provider": self.provider.name,
                "model": model_id,
                "payload_sha256": hashlib.sha256(ctx.encode("utf-8")).hexdigest(),
            },
        )
        if not self.provider.is_local:
            # require_approval=false in config is the operator's standing yes
            granted = not self.config.ai.require_approval or (approve is not None and approve(ctx))
            if granted:
                self.gateway.approvals.grant(
                    request.action, request.target, request.params, ttl=self.APPROVAL_TTL
                )
        decision = self.gateway.check(request)
        if not decision.allowed:
            raise ApprovalDenied(
                f"sending recon data to '{self.provider.name}' was not approved ({decision.reason})"
            )

        try:
            answer = self.provider.complete(SYSTEM_PROMPT, ctx, model=model_id, config=self.config)
        except Exception:
            self.gateway.report(request, "error")
            raise
        finally:
            if decision.approval_id:
                self.gateway.approvals.revoke(decision.approval_id)
        self.gateway.report(request, "sent")
        return Advice(
            provider=self.provider.name,
            model=model_id,
            is_local=self.provider.is_local,
            endpoint=endpoint,
            prompt=ctx,
            answer=answer,
        )


def make_advisor(config: Config, provider_name: Optional[str] = None) -> Optional[Advisor]:
    """Build an advisor for the named (or configured) provider; None if unknown."""
    name = (provider_name or config.ai.provider or "ollama").strip().lower()
    provider = get_provider(name)
    return Advisor(provider, config) if provider is not None else None
