"""Is there a newer release? One anonymous question to GitHub, at most once a day.

It only tells: nothing is downloaded or installed. The request carries no
capture data, no identifier and not even the installed version, and
``UPDATE_CHECK=0`` turns it off. Any failure (no internet, a firewall in the
way) is silent, because the app has to work without a connection.
"""
from __future__ import annotations

import re
import threading
import time
from typing import Optional, Tuple

import httpx

from . import __version__, config
from .models import UpdateStatus

RELEASES_API = "https://api.github.com/repos/sebaandrada-cell/PcapAnalyzer/releases/latest"
RELEASE_PAGE = "https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v%s"

_VERSION = re.compile(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})", re.ASCII)
Version = Tuple[int, int, int]

_lock = threading.Lock()
_latest: Optional[Version] = None
_next_check = 0.0  # time.monotonic() of the next request allowed


def parse_version(text: object) -> Optional[Version]:
    """``v1.12.0`` -> ``(1, 12, 0)``; None for anything else."""
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _fetch_latest() -> Optional[Version]:
    try:
        response = httpx.get(
            RELEASES_API,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "PcapAnalyzer"},
            timeout=config.UPDATE_CHECK_TIMEOUT_S,
            follow_redirects=True,
        )
        response.raise_for_status()
        body = response.json()
    except (httpx.HTTPError, ValueError):
        return None
    return parse_version(body.get("tag_name")) if isinstance(body, dict) else None


def _latest_version() -> Optional[Version]:
    global _latest, _next_check
    # Whoever arrives during a request waits for its answer instead of asking again.
    with _lock:
        if time.monotonic() >= _next_check:
            found = _fetch_latest()
            hours = config.UPDATE_CHECK_HOURS if found else config.UPDATE_CHECK_RETRY_HOURS
            _next_check = time.monotonic() + hours * 3600
            _latest = found or _latest
        return _latest


def update_status() -> UpdateStatus:
    if not config.UPDATE_CHECK:
        return UpdateStatus(enabled=False, current=__version__)
    latest = _latest_version()
    current = parse_version(__version__)
    if latest is None or current is None or latest <= current:
        return UpdateStatus(enabled=True, current=__version__)
    # The address is built from the checked numbers, never taken from the answer.
    text = "%d.%d.%d" % latest
    return UpdateStatus(enabled=True, current=__version__, newer=text, url=RELEASE_PAGE % text)
