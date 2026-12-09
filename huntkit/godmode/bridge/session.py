"""The session file that tells the Burp extension where the bridge is.

While ``huntkit godmode bridge serve`` runs, it writes ``bridge.json`` in the
HuntKit config directory with the URL, token and program. The file is
readable only by the user where the filesystem supports modes, and it is
removed when the bridge stops. The extension reads it so nobody has to
copy the token by hand.
"""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from ..licensing.state import config_home

SESSION_FILE = "bridge.json"


@dataclass(frozen=True)
class Session:
    url: str
    token: str
    program: str
    pid: int


def session_path() -> Path:
    return config_home() / SESSION_FILE


def write_session(session: Session, path: Path | None = None) -> Path:
    path = path or session_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(asdict(session), fh)
    return path


def read_session(path: Path | None = None) -> Session | None:
    path = path or session_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Session(
            url=str(data["url"]),
            token=str(data["token"]),
            program=str(data["program"]),
            pid=int(data["pid"]),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None


def remove_session(path: Path | None = None) -> None:
    with contextlib.suppress(FileNotFoundError):
        (path or session_path()).unlink()
