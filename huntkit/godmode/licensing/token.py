"""The license token format and the offline signature check.

A token is three dot-separated parts::

    HK1.<base64url payload JSON>.<base64url Ed25519 signature>

The signature covers the ASCII bytes of ``HK1.<payload>``, so verification
never depends on how the JSON was serialized. The payload names the key that
signed it (``kid``), which lets a later build add a key without breaking
licenses issued under the old one.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

PREFIX = "HK1"
PRODUCT = "huntkit"
EDITION = "godmode"
ALL_FEATURES = "*"


class LicenseError(ValueError):
    """The token is malformed, unsigned by a known key, or not for this build."""


@dataclass(frozen=True)
class License:
    license_id: str
    licensee: str
    kid: str
    features: tuple[str, ...]
    issued: date
    expires: date | None  # None means it never expires
    grace_days: int = 0
    product: str = PRODUCT
    edition: str = EDITION

    def grants(self, feature_id: str) -> bool:
        return ALL_FEATURES in self.features or feature_id in self.features

    def to_payload(self) -> dict[str, Any]:
        return {
            "v": 1,
            "product": self.product,
            "edition": self.edition,
            "kid": self.kid,
            "license_id": self.license_id,
            "licensee": self.licensee,
            "features": list(self.features),
            "issued": self.issued.isoformat(),
            "expires": self.expires.isoformat() if self.expires else None,
            "grace_days": self.grace_days,
        }


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def b64url_decode(text: str) -> bytes:
    # The stdlib decoder silently drops characters outside the alphabet.
    if not _B64URL.match(text):
        raise LicenseError("license is not valid base64")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise LicenseError("license is not valid base64") from exc


def signed_part(payload: Mapping[str, Any]) -> str:
    """The ``HK1.<payload>`` string a signer signs."""
    body = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode()
    return f"{PREFIX}.{b64url_encode(body)}"


def assemble(signed: str, signature: bytes) -> str:
    return f"{signed}.{b64url_encode(signature)}"


def _date(value: Any, field: str) -> date:
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        raise LicenseError(f"license field {field!r} is not a date") from exc


def _license_from(payload: Any) -> License:
    if not isinstance(payload, dict):
        raise LicenseError("license payload is not an object")
    try:
        features = payload["features"]
        if not isinstance(features, list) or not all(isinstance(f, str) for f in features):
            raise LicenseError("license field 'features' must be a list of ids")
        expires = payload.get("expires")
        lic = License(
            license_id=str(payload["license_id"]),
            licensee=str(payload["licensee"]),
            kid=str(payload["kid"]),
            features=tuple(features),
            issued=_date(payload["issued"], "issued"),
            expires=_date(expires, "expires") if expires else None,
            grace_days=int(payload.get("grace_days", 0)),
            product=str(payload["product"]),
            edition=str(payload["edition"]),
        )
    except KeyError as exc:
        raise LicenseError(f"license is missing field {exc.args[0]!r}") from exc
    except (TypeError, ValueError) as exc:
        if isinstance(exc, LicenseError):
            raise
        raise LicenseError(f"license has a bad field: {exc}") from exc
    if lic.grace_days < 0:
        raise LicenseError("license grace period is negative")
    return lic


def _verify_signature(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ModuleNotFoundError as exc:  # pragma: no cover - dependency is declared
        raise LicenseError("the 'cryptography' package is required to check licenses") from exc
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def decode(token: str, keys: Mapping[str, str]) -> License:
    """Verify ``token`` against ``keys`` (kid to base64 raw public key).

    The signature is checked before any payload field is trusted. Raises
    :class:`LicenseError` with a reason the operator can act on.
    """
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise LicenseError(f"not a HuntKit license (expected {PREFIX}.<payload>.<signature>)")
    payload_raw = b64url_decode(parts[1])
    signature = b64url_decode(parts[2])
    try:
        payload = json.loads(payload_raw)
    except ValueError as exc:
        raise LicenseError("license payload is not JSON") from exc

    kid = payload.get("kid") if isinstance(payload, dict) else None
    key_b64 = keys.get(str(kid)) if kid is not None else None
    if key_b64 is None:
        raise LicenseError(f"license was signed with an unknown key ({kid!r})")
    message = f"{parts[0]}.{parts[1]}".encode("ascii")
    if not _verify_signature(base64.b64decode(key_b64), signature, message):
        raise LicenseError("license signature does not match: it was altered or forged")

    lic = _license_from(payload)
    if lic.product != PRODUCT or lic.edition != EDITION:
        raise LicenseError(f"license is for {lic.product}/{lic.edition}, not {PRODUCT}/{EDITION}")
    return lic
