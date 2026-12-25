"""HuntKit God Mode: the edition layer on top of HuntKit Standard.

Everything God Mode adds lives under this package, kept separate from the
public core so the two can evolve without stepping on each other. All of
HuntKit, God Mode included, is MIT licensed.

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
