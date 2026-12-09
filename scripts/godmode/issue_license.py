"""Issue God Mode licenses by hand until the license server exists (Phase 3b).

This script is not part of the package and must never ship in a build: it
handles the private signing key.

    # one time: create a signing key (keep it out of every repository)
    python scripts/godmode/issue_license.py keygen ~/.huntkit-signing/godmode-k2.pem

    # issue a license
    python scripts/godmode/issue_license.py issue \\
        --key ~/.huntkit-signing/godmode-k1.pem --kid k1 \\
        --licensee "Example Corp" --days 365 --grace 14 --out example.license

Run it from the root of the private repository with ``PYTHONPATH=.`` (or after
``pip install -e .`` there), so ``huntkit.godmode`` is importable. A new key's
public half must be added to huntkit/godmode/licensing/keys.py before licenses
signed with it will verify.
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
import uuid
from datetime import date, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from huntkit.godmode.licensing.token import ALL_FEATURES, License, assemble, signed_part


def keygen(out: Path) -> str:
    """Write a new private key (refusing to overwrite) and return the public key."""
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def load_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{path} is not an Ed25519 private key")
    return key


def issue(
    key: Ed25519PrivateKey,
    *,
    kid: str,
    licensee: str,
    features: tuple[str, ...] = (ALL_FEATURES,),
    days: int | None = 365,
    grace_days: int = 14,
    issued: date | None = None,
    license_id: str | None = None,
) -> str:
    issued = issued or date.today()
    lic = License(
        license_id=license_id or f"hk-{uuid.uuid4().hex[:12]}",
        licensee=licensee,
        kid=kid,
        features=features,
        issued=issued,
        expires=issued + timedelta(days=days) if days else None,
        grace_days=grace_days,
    )
    signed = signed_part(lic.to_payload())
    return assemble(signed, key.sign(signed.encode("ascii")))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="create a new Ed25519 signing key")
    kg.add_argument("out", type=Path)

    iss = sub.add_parser("issue", help="sign a license")
    iss.add_argument("--key", type=Path, required=True)
    iss.add_argument("--kid", required=True)
    iss.add_argument("--licensee", required=True)
    iss.add_argument("--features", default=ALL_FEATURES, help="comma-separated ids, or *")
    iss.add_argument("--days", type=int, default=365, help="0 for no expiry")
    iss.add_argument("--grace", type=int, default=14)
    iss.add_argument("--id", dest="license_id")
    iss.add_argument("--out", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "keygen":
        public = keygen(args.out.expanduser())
        print(f"private key: {args.out}")
        print(f"public key (add to keys.py): {public}")
        return 0

    token = issue(
        load_key(args.key.expanduser()),
        kid=args.kid,
        licensee=args.licensee,
        features=tuple(f.strip() for f in args.features.split(",") if f.strip()),
        days=args.days or None,
        grace_days=args.grace,
        license_id=args.license_id,
    )
    if args.out:
        args.out.write_text(token + "\n", encoding="utf-8")
        print(f"license written to {args.out}")
    else:
        print(token)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
