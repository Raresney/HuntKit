"""Public keys this build trusts, by key id.

Only public keys live here. The matching private key never enters the
repository: it stays with whoever issues licenses (see
``scripts/godmode/issue_license.py``). To rotate, add a new key id, issue new
licenses under it, and drop the old id once those licenses have expired.
"""

from __future__ import annotations

PUBLIC_KEYS: dict[str, str] = {
    "k1": "YqtvbJB0SWqVgPigdoNmemMJA+ApeHxp8N/hGmh/0ho=",
}
