"""`huntkit godmode license`: activate, inspect, and remove the license."""

from __future__ import annotations

from pathlib import Path

import typer

from ...utils import terminal as term
from . import state
from .gate import EXIT_LICENSE

license_app = typer.Typer(
    no_args_is_help=True,
    help="Activate, inspect, or remove the God Mode license (checked offline).",
)


def _read_token(source: str) -> str:
    """Accept a path to a license file or the token itself."""
    candidate = Path(source).expanduser()
    if not source.startswith("HK1.") and candidate.is_file():
        return candidate.read_text(encoding="utf-8").strip()
    return source.strip()


def _print(st: state.LicenseState) -> None:
    lic = st.license
    rows = [("status", st.status.value)]
    if lic is not None:
        rows += [
            ("licensee", lic.licensee),
            ("license id", lic.license_id),
            ("features", ", ".join(lic.features)),
            ("issued", lic.issued.isoformat()),
            ("expires", lic.expires.isoformat() if lic.expires else "never"),
            ("grace period", f"{lic.grace_days} day(s)"),
            ("signing key", lic.kid),
        ]
    if st.reason:
        rows.append(("note", st.reason))
    term.print_table("God Mode license", ["field", "value"], rows)


@license_app.command("activate")
def activate(
    source: str = typer.Argument(..., help="License file, or the HK1.… token itself."),
) -> None:
    """Verify a license offline and store it for this user."""
    st = state.check_token(_read_token(source))
    if st.status in (state.Status.INVALID, state.Status.EXPIRED):
        _print(st)
        term.error("license not activated.")
        raise typer.Exit(EXIT_LICENSE)
    path = state.save(_read_token(source))
    _print(st)
    term.ok(f"license activated: {path}")
    if st.status is state.Status.GRACE:
        term.warn(st.summary())


@license_app.command("status")
def status() -> None:
    """Show the activated license and whether it is still valid."""
    st = state.current()
    if st.status is state.Status.MISSING:
        term.info("no license activated: run `huntkit godmode license activate <file>`.")
        raise typer.Exit(EXIT_LICENSE)
    _print(st)
    if not st.active:
        term.error(st.summary())
        raise typer.Exit(EXIT_LICENSE)
    if st.status is state.Status.GRACE:
        term.warn(st.summary())
    else:
        term.ok(st.summary())


@license_app.command("deactivate")
def deactivate() -> None:
    """Remove the stored license from this machine."""
    if state.remove():
        term.ok("license removed from this machine.")
    else:
        term.info("no license was activated.")
