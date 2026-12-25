"""Where God Mode keeps its per-user configuration.

Defaults to ``$HUNTKIT_CONFIG_HOME`` or ``~/.config/huntkit``. Tests point it at
a temporary directory.
"""

from __future__ import annotations

import os
from pathlib import Path


def config_home() -> Path:
    home = os.environ.get("HUNTKIT_CONFIG_HOME")
    return Path(home).expanduser() if home else Path.home() / ".config" / "huntkit"
