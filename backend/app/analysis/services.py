"""Signals for the "services" detectors: NTP exchanges and HTTP redirects.

Everything else those detectors need (QUIC, IPv6 fallback, proxies, SaaS) is
already in CaptureState; this module only keeps what the engine does not.

Privacy: a redirect keeps the host it points to and whether its path looks like
a firewall login page, never the query string (it often carries a token or the
user's original URL).
"""
from __future__ import annotations

import calendar
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .. import config
from ..tshark import field as fget

# Kiss-o'-Death codes a server sends instead of the time (RFC 5905 7.4).
KISS_CODES = {"DENY", "RSTR", "RATE"}

_MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
# tshark prints NTP timestamps as "Dec 16, 2025 10:18:20.010000228 UTC";
# newer releases may use ISO 8601 ("2025-12-16T10:18:20.010000228Z").
_TEXT_TIME = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2}),\s+(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(?:UTC)?$")
_ISO_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(?:Z|UTC)?$")

# Paths and ports of firewall login pages (captive portal / user auth).
_FIREWALL_PORTALS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"fgtauth|/fortiauth", re.I), "FortiGate"),
    (re.compile(r"^[^/]*:(6080|6081|6082)(/|$)"), "Palo Alto"),
    (re.compile(r"/php/uid\.php|/sslmgr|captiveportal", re.I), "Palo Alto"),
]


def ntp_time(value: Optional[str]) -> Optional[float]:
    """Epoch seconds of a tshark NTP timestamp, or None (NULL, unknown format)."""
    if not value or value.upper() == "NULL":
        return None
    text = value.strip()
    match = _TEXT_TIME.match(text)
    if match:
        month = _MONTHS.get(match.group(1))
        if month is None:
            return None
        year, day = int(match.group(3)), int(match.group(2))
        hour, minute, second = int(match.group(4)), int(match.group(5)), int(match.group(6))
        fraction = match.group(7)
    else:
        match = _ISO_TIME.match(text)
        if not match:
            return None
        year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
        hour, minute, second = int(match.group(4)), int(match.group(5)), int(match.group(6))
        fraction = match.group(7)
    try:
        whole = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    return whole + (float("0." + fraction) if fraction else 0.0)


@dataclass
class NtpPair:
    """NTP between one client and one server."""

    requests: int = 0
    replies: int = 0
    first_ts: float = 0.0
    last_request_ts: Optional[float] = None
    kiss: Optional[str] = None
    stratum_16: int = 0  # replies saying "not synchronised"
    offsets: List[float] = field(default_factory=list)  # seconds, server minus client


@dataclass
class Redirect:
    """An HTTP 3xx answer: which host was asked for and where it sends the user."""

    ts: float
    client: str
    server: str
    host: str
    target_host: str
    portal: Optional[str]  # vendor whose login page the redirect points to


@dataclass
class ServicesState:
    ntp: Dict[Tuple[str, str], NtpPair] = field(default_factory=dict)
    redirects: List[Redirect] = field(default_factory=list)


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _refid_text(value: Optional[str]) -> Optional[str]:
    """The refid as ASCII when it is a 4-letter code (tshark gives hex)."""
    if not value:
        return None
    try:
        raw = bytes.fromhex(value.replace(":", ""))
    except ValueError:
        return value.strip().upper()[:4] or None
    text = raw.rstrip(b"\x00").decode("ascii", "replace")
    return text.upper() if text.isalpha() else None


def track(state: ServicesState, layers: dict, chain: List[str], src: Optional[str],
          dst: Optional[str], ts: float) -> None:
    if "ntp" not in chain or not src or not dst:
        return
    mode = _int(fget(layers, "ntp.flags.mode"))
    if mode == 3:  # client request
        pair = state.ntp.get((src, dst))
        if pair is None:
            if len(state.ntp) >= config.MAX_NTP_PAIRS:
                return
            pair = state.ntp[(src, dst)] = NtpPair(first_ts=ts)
        pair.requests += 1
        pair.last_request_ts = ts
    elif mode == 4:  # server reply
        pair = state.ntp.get((dst, src))
        if pair is None:
            return  # the request is not in the capture
        pair.replies += 1
        stratum = _int(fget(layers, "ntp.stratum"))
        if stratum == 0:
            code = _refid_text(fget(layers, "ntp.refid"))
            if code in KISS_CODES:
                pair.kiss = code
            return
        if stratum == 16:
            pair.stratum_16 += 1
            return
        # T1 and T4 come from the capture, not from the packet: chrony puts a
        # random value in the request's transmit time (echoed back as "org").
        # So the offset is right when the capture is taken on (or next to) the client.
        t1 = pair.last_request_ts
        if t1 is None or not 0 <= ts - t1 <= 5.0:
            return
        t2 = ntp_time(fget(layers, "ntp.rec"))
        t3 = ntp_time(fget(layers, "ntp.xmt"))
        if t2 is None or t3 is None:
            return
        offset = ((t2 - t1) + (t3 - ts)) / 2.0
        if len(pair.offsets) < 50:
            pair.offsets.append(offset)


def portal_vendor(target: str) -> Optional[str]:
    for pattern, vendor in _FIREWALL_PORTALS:
        if pattern.search(target):
            return vendor
    return None


def note_redirect(state: ServicesState, request, status: int, location: Optional[str],
                  ts: float, sanitize) -> None:
    """Record a 3xx answer to ``request`` (an HttpRequestRow)."""
    if status not in (301, 302, 303, 307, 308) or not location or request is None:
        return
    if len(state.redirects) >= config.MAX_HTTP_REDIRECTS:
        return
    try:
        parts = urlsplit(location.strip())
    except ValueError:
        return
    target = parts.netloc or request.host
    if not target:
        return
    # Keep host:port and the path (portal markers live there), not the query.
    path = parts.path if parts.netloc else ""
    state.redirects.append(Redirect(
        ts=ts, client=request.client, server=request.server,
        host=sanitize(request.host.lower(), 128),
        target_host=sanitize((parts.hostname or target).lower(), 128),
        portal=portal_vendor(target + path),
    ))
