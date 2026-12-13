"""The God Mode feature catalog.

One row per capability the edition adds on top of Standard, in roadmap order.
A row records which private milestone delivers it, whether it is built yet, and
what it needs from outside HuntKit (a Java runtime for the Burp bridge) or from
the public core (the policy gateway that agents must act through).

The catalog is data, like the rule tables elsewhere in HuntKit: shipping a
feature means flipping its row to ``AVAILABLE`` in the same change that builds
it, so ``huntkit godmode status`` never claims more than exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FeatureStatus(str, Enum):
    AVAILABLE = "available"
    PLANNED = "planned"


@dataclass(frozen=True)
class Feature:
    id: str
    title: str
    summary: str
    milestone: str  # private-track milestone, see docs/godmode/ROADMAP.md
    status: FeatureStatus = FeatureStatus.PLANNED
    requires: tuple[str, ...] = ()  # prerequisite ids checked by `godmode doctor`
    paid: bool = True  # needs a license that grants it (see licensing/)

    @property
    def available(self) -> bool:
        return self.status is FeatureStatus.AVAILABLE


FEATURES: tuple[Feature, ...] = (
    Feature(
        id="godmode_core",
        title="God Mode core",
        summary="Edition detection, this feature catalog, and the status and doctor commands.",
        milestone="G0",
        status=FeatureStatus.AVAILABLE,
        paid=False,
    ),
    Feature(
        id="http_intel",
        title="HTTP intelligence",
        summary=(
            "Import Burp saved items and HAR, redact secrets at import, normalize "
            "requests, template endpoints, and analyze parameters."
        ),
        milestone="G1",
        status=FeatureStatus.AVAILABLE,
    ),
    Feature(
        id="licensing",
        title="Licensing",
        summary="Offline Ed25519 license verification and the license commands.",
        milestone="G2",
        status=FeatureStatus.AVAILABLE,
        paid=False,
    ),
    Feature(
        id="burp_bridge",
        title="Burp Suite bridge",
        summary=(
            "Montoya API extension and an authenticated local bridge into the HTTP "
            "intelligence engine."
        ),
        milestone="G3",
        status=FeatureStatus.AVAILABLE,
        requires=("java",),
    ),
    Feature(
        id="ai_agents",
        title="AI agent framework",
        summary="Orchestrator and agents with typed tools, every action through the policy gateway.",
        milestone="G4",
        status=FeatureStatus.AVAILABLE,
        requires=("policy_gateway",),
    ),
    Feature(
        id="advanced_testing",
        title="Testing engine",
        summary=(
            "Test plans per finding: a baseline, a step per Repeater draft, playbook "
            "checks, with evidence linked to each step."
        ),
        milestone="G5",
        status=FeatureStatus.AVAILABLE,
        requires=("policy_gateway",),
    ),
    Feature(
        id="evidence_engine",
        title="Evidence intelligence",
        summary=(
            "Findings with redacted, hashed evidence, a timeline from the audit log, "
            "and a confidence level derived from the evidence."
        ),
        milestone="G5",
        status=FeatureStatus.AVAILABLE,
    ),
    Feature(
        id="attack_graph",
        title="Attack graph",
        summary=(
            "Graph of hosts, endpoints, parameters, signals, leads, findings and "
            "evidence, with attack paths ranked by stage and DOT/Mermaid export."
        ),
        milestone="G6",
        status=FeatureStatus.AVAILABLE,
    ),
    Feature(
        id="web_dashboard",
        title="Web dashboard",
        summary=(
            "Read-only local web view: overview, attack paths, graph, findings with "
            "plans and evidence, traffic, agents."
        ),
        milestone="G7",
        status=FeatureStatus.AVAILABLE,
    ),
)


def get_feature(feature_id: str) -> Feature | None:
    """Look a feature up by id, case-insensitively."""
    key = feature_id.strip().lower()
    return next((f for f in FEATURES if f.id == key), None)


def available_features() -> list[Feature]:
    return [f for f in FEATURES if f.available]
