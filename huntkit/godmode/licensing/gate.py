"""The check every paid command runs before it does any work."""

from __future__ import annotations

import typer

from ...utils import terminal as term
from ..features import get_feature
from . import state

# Exit code for "this needs a license", distinct from usage errors (2).
EXIT_LICENSE = 3


def current_state() -> state.LicenseState:
    """Indirection point so tests can supply a license without a real key."""
    return state.current()


def require(feature_id: str) -> state.LicenseState:
    """Stop the command unless the active license grants ``feature_id``.

    Free features pass without a license. In the grace period the command
    runs and warns.
    """
    feature = get_feature(feature_id)
    if feature is not None and not feature.paid:
        return current_state()
    st = current_state()
    title = feature.title if feature else feature_id
    if not st.active:
        term.error(f"{title} needs a God Mode license ({st.summary()}).")
        term.info("activate one with `huntkit godmode license activate <file>`.")
        raise typer.Exit(EXIT_LICENSE)
    if not st.grants(feature_id):
        term.error(f"your license does not include {title} ({feature_id}).")
        raise typer.Exit(EXIT_LICENSE)
    if st.status is state.Status.GRACE:
        term.warn(f"license {st.summary()}.")
    return st
