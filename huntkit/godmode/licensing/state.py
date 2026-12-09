"""Where a license stands today, and where the activated one is kept.

``evaluate`` turns a verified license and a date into a ``LicenseState``.
Inside the grace period paid features keep working and every command warns;
after it they stop. The activated token is a single file under the HuntKit
config directory (``$HUNTKIT_CONFIG_HOME`` or ``~/.config/huntkit``).
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from enum import Enum
from pathlib import Path

from .keys import PUBLIC_KEYS
from .token import License, LicenseError, decode

LICENSE_FILE = "godmode.license"


class Status(str, Enum):
    VALID = "valid"
    GRACE = "grace"  # expired, still inside the grace period
    EXPIRED = "expired"
    INVALID = "invalid"
    MISSING = "missing"


@dataclass(frozen=True)
class LicenseState:
    status: Status
    license: License | None = None
    reason: str = ""
    days_left: int | None = None  # until expiry (VALID) or end of grace (GRACE)

    @property
    def active(self) -> bool:
        """True when paid features may run."""
        return self.status in (Status.VALID, Status.GRACE)

    def grants(self, feature_id: str) -> bool:
        return self.active and self.license is not None and self.license.grants(feature_id)

    def summary(self) -> str:
        lic = self.license
        if self.status is Status.MISSING:
            return "none activated"
        if lic is None:
            return f"{self.status.value}: {self.reason}"
        if lic.expires is None:
            until = "never expires"
        elif self.status is Status.GRACE:
            until = f"expired {lic.expires}, grace ends in {self.days_left} day(s)"
        elif self.status is Status.EXPIRED:
            until = f"expired {lic.expires}"
        else:
            until = f"expires {lic.expires} ({self.days_left} day(s) left)"
        return f"{self.status.value}: {lic.licensee} ({lic.license_id}), {until}"


def evaluate(lic: License, today: date) -> LicenseState:
    # One day of slack for time zones between issuer and user.
    if lic.issued > today + timedelta(days=1):
        return LicenseState(Status.INVALID, lic, "issued in the future: check the system clock")
    if lic.expires is None:
        return LicenseState(Status.VALID, lic)
    if today <= lic.expires:
        return LicenseState(Status.VALID, lic, days_left=(lic.expires - today).days)
    grace_end = lic.expires + timedelta(days=lic.grace_days)
    if today <= grace_end:
        return LicenseState(
            Status.GRACE, lic, "license expired; renew it", (grace_end - today).days
        )
    return LicenseState(Status.EXPIRED, lic, "license expired; renew it")


def config_home() -> Path:
    home = os.environ.get("HUNTKIT_CONFIG_HOME")
    return Path(home).expanduser() if home else Path.home() / ".config" / "huntkit"


def license_path() -> Path:
    return config_home() / LICENSE_FILE


def check_token(
    token: str, *, today: date | None = None, keys: Mapping[str, str] = PUBLIC_KEYS
) -> LicenseState:
    try:
        lic = decode(token, keys)
    except LicenseError as exc:
        return LicenseState(Status.INVALID, reason=str(exc))
    return evaluate(lic, today or date.today())


def current(
    *, today: date | None = None, path: Path | None = None, keys: Mapping[str, str] = PUBLIC_KEYS
) -> LicenseState:
    """The state of the activated license, checked fresh on every call."""
    path = path or license_path()
    if not path.is_file():
        return LicenseState(Status.MISSING, reason="no license activated")
    return check_token(path.read_text(encoding="utf-8"), today=today, keys=keys)


def save(token: str, path: Path | None = None) -> Path:
    path = path or license_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token.strip() + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):  # best effort on filesystems without modes
        path.chmod(0o600)
    return path


def remove(path: Path | None = None) -> bool:
    path = path or license_path()
    if not path.is_file():
        return False
    path.unlink()
    return True
