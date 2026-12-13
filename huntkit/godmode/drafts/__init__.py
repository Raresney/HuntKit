"""Repeater drafts: requests agents propose and the operator sends from Burp.

A draft is built from a captured exchange and may not change its host. It is
stored as ``proposed``; the operator approves it; the bridge hands it to Burp
Repeater; the operator sends it. HuntKit itself never sends a draft.
"""

from __future__ import annotations

from .model import APPROVED, DELIVERED, PROPOSED, REJECTED, Draft, DraftError, build_draft
from .store import load_draft, load_drafts, next_deliverable, save_drafts, set_status

__all__ = [
    "APPROVED",
    "DELIVERED",
    "PROPOSED",
    "REJECTED",
    "Draft",
    "DraftError",
    "build_draft",
    "load_draft",
    "load_drafts",
    "next_deliverable",
    "save_drafts",
    "set_status",
]
