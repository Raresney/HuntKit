"""Which edition is running, and whether the core underneath is one we support.

God Mode is built from the private repository as the Standard package plus
``huntkit/godmode``. The core is merged in from the public repository and a
merge can change its API, so the God Mode layer states the oldest core release
it was written against and checks it at runtime.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .. import __version__ as CORE_VERSION

EDITION = "godmode"
EDITION_TITLE = "God Mode"
GODMODE_VERSION = "0.1.0-dev"

# Oldest core release this layer was written against.
MIN_CORE: tuple[int, int, int] = (0, 4, 0)

# Licensing lands in milestone G2. Until then the edition runs unlicensed and
# reports that state in `status` and `doctor`.
LICENSE_STATE = "not enforced yet (licensing lands in G2)"

_VERSION_RE = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version(text: str) -> tuple[int, int, int] | None:
    """Read the numeric release part of a version string.

    ``"0.4.0"``, ``"v0.5.0"``, ``"0.5.0-dev"`` and ``"0.5.0rc1"`` all parse; any
    pre-release suffix is ignored. Missing minor or patch parts count as 0.
    Returns None when the string does not start with a number.
    """
    m = _VERSION_RE.match(text or "")
    if m is None:
        return None
    major, minor, patch = (int(part) if part else 0 for part in m.groups())
    return major, minor, patch


def core_compatible(core_version: str = CORE_VERSION) -> bool:
    """True when ``core_version`` is at least :data:`MIN_CORE`."""
    parsed = parse_version(core_version)
    return parsed is not None and parsed >= MIN_CORE


@dataclass(frozen=True)
class EditionInfo:
    edition: str
    title: str
    core_version: str
    godmode_version: str
    core_ok: bool
    license: str


def edition_info(core_version: str = CORE_VERSION) -> EditionInfo:
    """Describe the running build."""
    return EditionInfo(
        edition=EDITION,
        title=EDITION_TITLE,
        core_version=core_version,
        godmode_version=GODMODE_VERSION,
        core_ok=core_compatible(core_version),
        license=LICENSE_STATE,
    )
