"""Readiness checks for the God Mode edition.

``huntkit doctor`` checks the recon toolchain. This checks what God Mode adds on
top: a core it supports, a writable workspace root, the prerequisites the
catalog lists (a Java runtime for the Burp bridge, the core policy gateway for
agents), and that the AI settings keep the cloud-approval gate on.

Only two things are failures: a core older than the edition supports, and a
workspace root that cannot be written. A missing prerequisite for a feature that
is still planned is a warning or a note, never a failure.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ..ai import get_provider
from ..core.config import Config
from .edition import CORE_VERSION, MIN_CORE, core_compatible
from .features import FEATURES
from .licensing.state import LicenseState, Status, current

WhichFn = Callable[[str], str | None]
FindSpecFn = Callable[[str], object]

# The public-core module the agents and active God Mode features must act
# through (roadmap Phase 2). Present once that phase is merged in from upstream.
POLICY_MODULE = "huntkit.policy"


class CheckState(str, Enum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class Check:
    name: str
    state: CheckState
    detail: str


def _needed_by(prereq: str) -> str:
    ids = [f.id for f in FEATURES if prereq in f.requires]
    return ", ".join(ids) or "-"


def check_core(core_version: str = CORE_VERSION) -> Check:
    minimum = ".".join(str(n) for n in MIN_CORE)
    if core_compatible(core_version):
        return Check("core version", CheckState.OK, f"{core_version} (needs >= {minimum})")
    return Check(
        "core version",
        CheckState.FAIL,
        f"{core_version} is older than {minimum}; merge upstream/main",
    )


def check_workspace(base: Path) -> Check:
    """The workspace root must be writable, or creatable under a writable parent."""
    target = base
    while not target.exists():
        if target.parent == target:
            break
        target = target.parent
    if target.is_dir() and os.access(target, os.W_OK):
        note = "" if target == base else " (will be created)"
        return Check("workspace root", CheckState.OK, f"{base}{note}")
    return Check("workspace root", CheckState.FAIL, f"{base} is not writable")


def check_java(which: WhichFn = shutil.which) -> Check:
    path = which("java")
    if path:
        return Check("java runtime", CheckState.OK, path)
    return Check(
        "java runtime",
        CheckState.WARN,
        f"not on PATH; needed by {_needed_by('java')} (install a JDK 17+)",
    )


def check_policy(find_spec: FindSpecFn = importlib.util.find_spec) -> Check:
    if find_spec(POLICY_MODULE) is not None:
        return Check("policy gateway", CheckState.OK, POLICY_MODULE)
    return Check(
        "policy gateway",
        CheckState.INFO,
        f"not in core yet (public Phase 2); {_needed_by('policy_gateway')} wait for it",
    )


def check_ai(config: Config) -> Check:
    name = (config.ai.provider or "ollama").strip().lower()
    provider = get_provider(name)
    if provider is None:
        return Check("ai provider", CheckState.WARN, f"unknown provider '{name}'")
    if provider.is_local:
        return Check("ai provider", CheckState.OK, f"{name} (local, nothing leaves the host)")
    if config.ai.require_approval:
        return Check("ai provider", CheckState.OK, f"{name} (cloud, approval gate on)")
    return Check(
        "ai provider",
        CheckState.WARN,
        f"{name} (cloud) with require_approval off; engagement data can leave unprompted",
    )


def check_license(st: LicenseState | None = None) -> Check:
    """A missing license only warns: the free commands still work without one."""
    st = st or current()
    if st.status is Status.VALID:
        return Check("license", CheckState.OK, st.summary())
    if st.status is Status.MISSING:
        return Check(
            "license",
            CheckState.WARN,
            "none activated; paid features are locked (`huntkit godmode license activate <file>`)",
        )
    if st.status is Status.GRACE:
        return Check("license", CheckState.WARN, st.summary())
    return Check("license", CheckState.FAIL, st.summary())


def run_checks(
    config: Config,
    *,
    base: Path,
    core_version: str = CORE_VERSION,
    which: WhichFn = shutil.which,
    find_spec: FindSpecFn = importlib.util.find_spec,
) -> list[Check]:
    """Run every God Mode readiness check, in display order."""
    return [
        check_core(core_version),
        check_workspace(base),
        check_license(),
        check_ai(config),
        check_policy(find_spec),
        check_java(which),
    ]


def has_failures(checks: list[Check]) -> bool:
    return any(c.state is CheckState.FAIL for c in checks)
