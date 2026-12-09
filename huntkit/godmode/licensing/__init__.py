"""G2 licensing: offline Ed25519 verification of God Mode licenses.

The public core has none of this code. Only the God Mode build carries the
check, the public keys it trusts, and the ``license`` commands.
"""

from __future__ import annotations

from .gate import EXIT_LICENSE, require
from .keys import PUBLIC_KEYS
from .state import LicenseState, Status, check_token, current, evaluate
from .token import License, LicenseError, decode

__all__ = [
    "EXIT_LICENSE",
    "PUBLIC_KEYS",
    "License",
    "LicenseError",
    "LicenseState",
    "Status",
    "check_token",
    "current",
    "decode",
    "evaluate",
    "require",
]
