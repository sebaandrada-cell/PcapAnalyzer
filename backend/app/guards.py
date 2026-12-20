"""Cost and abuse guards: per-IP throttling and hard daily caps on paid AI calls."""
from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from typing import Deque, Dict, List, Mapping, Optional, Tuple, Union

from fastapi import HTTPException, Request

from . import config, pricing
from .i18n import tr

_WINDOW_SECONDS = 60.0
_MAX_TRACKED_KEYS = 10000


_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_parsed_proxies: Optional[Tuple[str, List[_Network]]] = None


def _trusted_networks() -> List[_Network]:
    """``config.TRUSTED_PROXIES`` parsed once (re-parsed if the setting changes)."""
    global _parsed_proxies
    raw = config.TRUSTED_PROXIES
    if _parsed_proxies is None or _parsed_proxies[0] != raw:
        networks: List[_Network] = []
        for item in raw.split(","):
            item = item.strip()
            if not item or item == "*":
                continue
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ValueError("TRUSTED_PROXIES: %r is not an address or network." % item)
        _parsed_proxies = (raw, networks)
    return _parsed_proxies[1]


def _is_trusted_proxy(peer: str) -> bool:
    if any(item.strip() == "*" for item in config.TRUSTED_PROXIES.split(",")):
        return True
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False  # "unknown" or a test client name: never trusted
    return any(address in network for network in _trusted_networks())


def client_ip(request: Request) -> str:
    """Best-effort client IP behind reverse proxies.

    X-Forwarded-For is only read when the request comes from a trusted proxy
    (``TRUSTED_PROXIES``); from any other peer the header is client-supplied
    and the peer address is the client. Every trusted proxy appends the
    address it saw, so we skip ``TRUSTED_PROXY_HOPS`` entries from the right
    and take the next one; entries further left are client-supplied and
    spoofable. With fewer entries than expected we fall back to the rightmost
    one (shared bucket, never spoofable), so a short or malformed header never
    raises.
    """
    peer = request.client.host if request.client else "unknown"
    if not _is_trusted_proxy(peer):
        return peer
    entries = [
        e.strip()
        for e in request.headers.get("x-forwarded-for", "").split(",")
        if e.strip()
    ]
    if entries:
        index = len(entries) - 1 - config.TRUSTED_PROXY_HOPS
        return entries[index] if index >= 0 else entries[-1]
    return peer


class IpRateLimiter:
    """Sliding-window limiter with a bounded key table (no unbounded memory)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}

    def check(self, key: str, limit: int) -> None:
        if limit <= 0:
            return
        now = time.monotonic()
        with self._lock:
            if key not in self._hits and len(self._hits) >= _MAX_TRACKED_KEYS:
                self._evict(now)
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] >= _WINDOW_SECONDS:
                hits.popleft()
            if len(hits) >= limit:
                retry = max(1, int(_WINDOW_SECONDS - (now - hits[0])))
                raise HTTPException(
                    status_code=429,
                    detail=tr("Demasiadas solicitudes desde esta IP. Inténtalo en unos segundos.", "Too many requests from this IP. Try again in a few seconds."),
                    headers={"Retry-After": str(retry)},
                )
            hits.append(now)

    def _evict(self, now: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or now - v[-1] >= _WINDOW_SECONDS]:
            del self._hits[key]
        if len(self._hits) >= _MAX_TRACKED_KEYS:
            self._hits.clear()  # under a flood, fail open on memory, not on cost


class DailyBudget:
    """Hard daily caps on AI spending, per principal and globally, reset every 24 h.

    The main caps are in euros (``LLM_MAX_EUR_PER_DAY*``): ``consume`` checks
    them before a question and ``charge`` adds what each model call cost.
    The optional question caps (``LLM_MAX_CALLS_PER_DAY*``) count ``consume``.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._day = int(time.time() // 86400)
        self._per_principal: Dict[str, int] = {}
        self._global = 0
        self._eur_per_principal: Dict[str, float] = {}
        self._eur_global = 0.0

    def _roll_day(self) -> None:
        today = int(time.time() // 86400)
        if today != self._day:
            self._day = today
            self._per_principal.clear()
            self._global = 0
            self._eur_per_principal.clear()
            self._eur_global = 0.0

    def _eur_exceeded(self, principal: str) -> Optional[str]:
        """Which euro cap is spent ("global" or "principal"), or None."""
        if config.LLM_MAX_EUR_PER_DAY_GLOBAL > 0 and self._eur_global >= config.LLM_MAX_EUR_PER_DAY_GLOBAL:
            return "global"
        if config.LLM_MAX_EUR_PER_DAY > 0 and self._eur_per_principal.get(principal, 0.0) >= config.LLM_MAX_EUR_PER_DAY:
            return "principal"
        return None

    def consume(self, principal: str) -> None:
        """Admit one question or refuse it with a 429."""
        with self._lock:
            self._roll_day()
            spent = self._eur_exceeded(principal)
            if spent == "global":
                raise HTTPException(
                    status_code=429,
                    detail=tr("Límite diario global de gasto en IA alcanzado (%.2f €). Vuelve mañana.",
                              "The global daily AI spending limit was reached (€%.2f). Come back tomorrow.")
                    % config.LLM_MAX_EUR_PER_DAY_GLOBAL,
                )
            if spent == "principal":
                raise HTTPException(
                    status_code=429,
                    detail=tr("Has alcanzado tu límite diario de gasto en IA (%.2f €).",
                              "You reached your daily AI spending limit (€%.2f).")
                    % config.LLM_MAX_EUR_PER_DAY,
                )
            if config.LLM_MAX_CALLS_PER_DAY_GLOBAL and self._global >= config.LLM_MAX_CALLS_PER_DAY_GLOBAL:
                raise HTTPException(
                    status_code=429,
                    detail=tr("Límite diario global de diagnósticos IA alcanzado. Vuelve mañana.", "The global daily AI limit was reached. Come back tomorrow."),
                )
            used = self._per_principal.get(principal, 0)
            if config.LLM_MAX_CALLS_PER_DAY and used >= config.LLM_MAX_CALLS_PER_DAY:
                raise HTTPException(
                    status_code=429,
                    detail=tr("Has alcanzado el límite diario de consultas IA.", "You reached your daily AI limit."),
                )
            self._per_principal[principal] = used + 1
            self._global += 1

    def charge(self, principal: str, usage: Mapping[str, int], model: Optional[str]) -> float:
        """Add the estimated cost of one model call; returns it in euros."""
        eur = pricing.cost_eur(usage, model)
        with self._lock:
            self._roll_day()
            self._eur_per_principal[principal] = self._eur_per_principal.get(principal, 0.0) + eur
            self._eur_global += eur
        return eur

    def spent_eur(self, principal: str) -> float:
        with self._lock:
            self._roll_day()
            return self._eur_per_principal.get(principal, 0.0)

    def exhausted(self, principal: str) -> bool:
        """Whether a euro cap is spent (to stop an investigation mid-turn)."""
        with self._lock:
            self._roll_day()
            return self._eur_exceeded(principal) is not None


ip_limiter = IpRateLimiter()
llm_budget = DailyBudget()
