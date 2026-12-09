"""Shared God Mode fixtures: an isolated config home and a license stand-in.

Paid commands check the license before they run. Tests of those commands are
about the command, not the license, so an autouse fixture grants every
feature. Tests that exercise the real check request ``real_license``.
"""

from __future__ import annotations

import base64
from datetime import date

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from huntkit.godmode.licensing import gate, keys
from huntkit.godmode.licensing.state import LicenseState, Status
from huntkit.godmode.licensing.token import License, assemble, signed_part

TEST_KID = "test"


@pytest.fixture(autouse=True)
def _godmode_isolation(request, tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg-default"))
    if "real_license" in request.fixturenames:
        return
    granted = LicenseState(
        Status.VALID,
        License("hk-test", "tests", TEST_KID, ("*",), date(2026, 1, 1), None),
    )
    monkeypatch.setattr(gate, "current_state", lambda: granted)


@pytest.fixture
def real_license():
    """Marker fixture: keep the real license check for this test."""
    return None


class Signer:
    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.public_b64 = base64.b64encode(raw).decode()

    def token(self, **overrides) -> str:
        payload = License(
            license_id="hk-0001",
            licensee="Acme Security",
            kid=TEST_KID,
            features=("*",),
            issued=date(2026, 1, 1),
            expires=date(2027, 1, 1),
            grace_days=14,
        ).to_payload()
        payload.update(overrides)
        signed = signed_part(payload)
        return assemble(signed, self.key.sign(signed.encode("ascii")))


@pytest.fixture
def signer(monkeypatch, real_license):
    """A throwaway key the build trusts for the duration of one test."""
    s = Signer()
    monkeypatch.setitem(keys.PUBLIC_KEYS, TEST_KID, s.public_b64)
    return s
