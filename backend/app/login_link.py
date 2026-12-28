"""One-time login code, so the browser opens with the access token already set.

``start.sh``, ``start.ps1`` and ``start-local.sh`` run ``python -m app.login_link``
next to the running backend (inside the container with Docker) and open
``http://localhost:8080/#login=<code>``. The web app exchanges the code for the
token with ``POST /login/exchange``.

The token itself never goes in the URL: browsers keep addresses in their history
(and sync it), and other programs can read the command line that opens the
browser. A code works once and for a few minutes, and only its SHA-256 is kept,
in a private directory, as an empty file whose name is the hash.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sys
import time

from . import config

_CODE_RE = re.compile(r"[0-9a-f]{64}")


def _path_for(code: str) -> str:
    return os.path.join(config.LOGIN_LINK_DIR, hashlib.sha256(code.encode("ascii")).hexdigest())


def _expired(mtime: float) -> bool:
    age = time.time() - mtime
    # A file from the future means the clock moved: do not trust it either.
    return age > config.LOGIN_LINK_TTL_S or age < -5


def _purge() -> None:
    for entry in os.scandir(config.LOGIN_LINK_DIR):
        try:
            if _expired(entry.stat().st_mtime):
                os.unlink(entry.path)
        except FileNotFoundError:
            pass


def available() -> bool:
    """Only the local token mode has a token to hand over."""
    return config.AUTH_MODE == "token" and not config.SUPABASE_ENABLED and bool(config.API_TOKENS)


def create_code() -> str:
    os.makedirs(config.LOGIN_LINK_DIR, mode=0o700, exist_ok=True)
    os.chmod(config.LOGIN_LINK_DIR, 0o700)
    _purge()
    code = secrets.token_hex(32)
    os.close(os.open(_path_for(code), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return code


def redeem(code: str) -> bool:
    """True once per code. Removing the file is what uses it up, so two
    simultaneous requests cannot both succeed."""
    if not _CODE_RE.fullmatch(code):
        return False
    path = _path_for(code)
    try:
        mtime = os.stat(path).st_mtime
        os.unlink(path)
    except OSError:
        return False
    return not _expired(mtime)


def main() -> int:
    if not available():
        print("No API token to hand over.", file=sys.stderr)
        return 1
    print(create_code())
    return 0


if __name__ == "__main__":
    sys.exit(main())
