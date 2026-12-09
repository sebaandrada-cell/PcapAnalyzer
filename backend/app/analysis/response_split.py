"""Network or server? Split each server's response time into network RTT and
the time the server itself takes.

* Network: tcp.analysis.initial_rtt of the conversations opened towards the
  server (SYN to the handshake's final ACK, so it is the full round trip
  wherever the capture was taken).
* Server: application response times measured on the wire: HTTP (request to
  the first byte of the answer), SMB2 and LDAP (``smb2.time``/``ldap.time`` on
  the server's responses) and DNS.

A response time measured at the client includes one round trip, so the
server's own share is the response minus the RTT. The verdict says which side
dominates; it is a hint for the technician, not proof.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from statistics import median
from typing import Dict, Iterable, List, Optional, Tuple

from .. import config
from ..models import ResponseSplit
from ..tshark import field as fget


@dataclass
class ResponseSplitState:
    # server -> protocol -> response times (seconds)
    samples: Dict[str, Dict[str, List[float]]] = field(default_factory=dict)
    truncated: bool = False


def _seconds(value: Optional[str]) -> Optional[float]:
    try:
        seconds = float(value) if value is not None else None
    except ValueError:
        return None
    return seconds if seconds is not None and seconds >= 0 else None


def add_sample(state: ResponseSplitState, server: str, protocol: str, seconds: float) -> None:
    per_server = state.samples.get(server)
    if per_server is None:
        if len(state.samples) >= config.MAX_NETAPP_SERVERS:
            state.truncated = True
            return
        per_server = state.samples[server] = {}
    bucket = per_server.setdefault(protocol, [])
    if len(bucket) < config.MAX_NETAPP_SAMPLES:
        bucket.append(seconds)


def track(state: ResponseSplitState, layers: dict, chain: List[str], src: Optional[str]) -> None:
    """SMB2 and LDAP responses carry the time since their request."""
    if not src:
        return
    for protocol, name in (("SMB2", "smb2.time"), ("LDAP", "ldap.time")):
        if protocol.lower() in chain:
            seconds = _seconds(fget(layers, name))
            if seconds is not None:
                add_sample(state, src, protocol, seconds)


def _p95(values: List[float]) -> float:
    ordered = sorted(values)  # nearest-rank percentile
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _verdict(network_ms: Optional[float], server_ms: float) -> str:
    if network_ms is None:
        return "unknown"
    think = max(0.0, server_ms - network_ms)
    slow = server_ms >= config.NETAPP_SLOW_MS
    net_slow = network_ms >= config.NETAPP_NET_SLOW_MS
    if not slow and not net_slow:
        return "fast"
    if think >= config.NETAPP_RATIO * network_ms:
        return "server"
    if net_slow and think < network_ms:
        return "network"
    return "both"


def build(state: ResponseSplitState, rtts: Iterable[Tuple[str, float]],
          http: Iterable[Tuple[str, float]], dns: Iterable[Tuple[str, float]]) -> List[ResponseSplit]:
    """``rtts``: (server, initial RTT s); ``http``/``dns``: (server, response s)."""
    for server, seconds in http:
        add_sample(state, server, "HTTP", seconds)
    for server, seconds in dns:
        add_sample(state, server, "DNS", seconds)
    rtt_by_server: Dict[str, List[float]] = {}
    for server, seconds in rtts:
        bucket = rtt_by_server.setdefault(server, [])
        if len(bucket) < config.MAX_NETAPP_SAMPLES:
            bucket.append(seconds)

    rows: List[ResponseSplit] = []
    for server, per_protocol in state.samples.items():
        responses = [s for values in per_protocol.values() for s in values]
        if len(responses) < config.NETAPP_MIN_SAMPLES:
            continue
        rtt = rtt_by_server.get(server)
        network_ms = round(median(rtt) * 1000, 1) if rtt else None
        server_ms = round(median(responses) * 1000, 1)
        rows.append(ResponseSplit(
            server=server,
            protocols=sorted(per_protocol),
            network_ms=network_ms,
            network_samples=len(rtt) if rtt else 0,
            server_ms=server_ms,
            server_p95_ms=round(_p95(responses) * 1000, 1),
            server_think_ms=round(max(0.0, server_ms - network_ms), 1) if network_ms is not None else None,
            samples=len(responses),
            verdict=_verdict(network_ms, server_ms),
        ))
    rows.sort(key=lambda r: -r.server_ms)
    return rows[:config.MAX_NETAPP_ROWS]
