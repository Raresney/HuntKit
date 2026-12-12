"""HuntKit God Mode: the private edition layer on top of HuntKit Standard.

Everything God Mode adds lives under this package so the public core can be
merged in from upstream without conflicts (see docs/godmode/ROADMAP.md). The
public core stays MIT; this package is proprietary (see LICENSE beside it).

G0 provides the edition skeleton: edition and core-compatibility info, the
feature catalog, and readiness checks, exposed as ``huntkit godmode``.
"""

from __future__ import annotations

from . import actions as actions  # registers God Mode gateway actions
from .doctor import Check, CheckState, has_failures, run_checks
from .edition import (
    EDITION,
    EDITION_TITLE,
    GODMODE_VERSION,
    MIN_CORE,
    EditionInfo,
    core_compatible,
    edition_info,
    parse_version,
)
from .features import FEATURES, Feature, FeatureStatus, available_features, get_feature

__all__ = [
    "EDITION",
    "EDITION_TITLE",
    "FEATURES",
    "GODMODE_VERSION",
    "MIN_CORE",
    "Check",
    "CheckState",
    "EditionInfo",
    "Feature",
    "FeatureStatus",
    "available_features",
    "core_compatible",
    "edition_info",
    "get_feature",
    "has_failures",
    "parse_version",
    "run_checks",
]
