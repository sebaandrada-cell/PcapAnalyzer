"""Response time of any TCP service, encrypted or not.

One side asks, the other answers: the time from the last byte of a request to
the first byte of its answer is how long the service took, and reading it needs
only directions, sizes and times (the idea behind TRANSUM's service time). So
it works for HTTPS, databases and in-house protocols alike.

What it cannot see, and how it is handled:

* A capture taken at the client includes one network round trip.
* TLS 1.3 and HTTP/2 servers send short messages nobody asked for (session
  tickets, SETTINGS). In the first answer of a TLS conversation those do not
  count as the answer when more data follows.
* HTTP/2 interleaves requests; small client records sent while an answer is
  arriving (window updates, acknowledgements) do not start a request.
* Turns with retransmissions are left out: that time was lost by the network.
* Interactive and push protocols have no answer time worth the name. The known
  ones are skipped; the rest give themselves away because either side talks
  again on its own, without waiting for the other (``unprompted``).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from statistics import median
from typing import Dict, Iterable, List, Optional, Tuple

from .. import config
from ..models import ResponsePoint, ResponseTimes, ServiceTiming

# Interactive, push or already measured by their own time field.
_NOT_REQUEST_RESPONSE = frozenset({
    "ssh", "telnet", "vnc", "rdp", "tpkt", "x11", "bgp", "sip", "rtsp", "imap", "mqtt", "xmpp",
    "websocket", "irc", "bittorrent", "openvpn", "ftp-data", "smb", "smb2", "nbss", "ldap", "dns",
})
_APPLICATION_DATA = 23
_FIRST_ANSWER_NOISE = 1000   # bytes: session tickets, HTTP/2 SETTINGS
_FINISHED_MAX = 110          # bytes: a TLS 1.3 client Finished on its own
_SMALL_RECORD = 64           # bytes: HTTP/2 WINDOW_UPDATE, SETTINGS or PING


@dataclass
class TurnState:
    """Per TCP conversation: the request being answered."""

    tls: bool = False
    started: bool = False      # TLS only: application data seen
    ignored: bool = False
    turns: int = 0
    req_ts: Optional[float] = None    # last byte of the request
    req_bytes: int = 0
    resp_ts: Optional[float] = None   # first byte of the answer
    resp_frame: int = 0
    resp_bytes: int = 0
    resp_last_ts: float = 0.0
    lossy: bool = False
    unprompted: int = 0  # times one side spoke again after a pause, unasked
    # Where the time went, for analysis/waterfall.py. Unlike the samples, turns
    # with retransmissions count: that time was spent all the same.
    tls_ts: Optional[float] = None        # first TLS message
    tls_last_ts: float = 0.0              # last one before application data
    tls_done_ts: Optional[float] = None   # handshake over
    wait_s: float = 0.0
    receive_s: float = 0.0
    slowest_s: float = -1.0
    slowest_frame: int = 0


@dataclass
class ServiceTurns:
    tls: bool = False
    http: bool = False
    # (answer time, wait s, stream, frame of the answer)
    samples: List[Tuple[float, float, int, int]] = field(default_factory=list)


@dataclass
class TurnsState:
    services: Dict[Tuple[str, int], ServiceTurns] = field(default_factory=dict)
    samples: int = 0
    truncated: bool = False


def _content_types(values: Iterable[object]) -> List[int]:
    found = []
    for value in values:
        try:
            found.append(int(str(value), 0))
        except ValueError:
            continue
    return found


def _client_is_src(conv) -> bool:
    """The SYN sender is the client; without its SYN, the higher port is."""
    return conv.syn_ts is not None or conv.src_port >= conv.dst_port


def server_end(conv) -> Tuple[str, int]:
    return (conv.dst, conv.dst_port) if _client_is_src(conv) else (conv.src, conv.src_port)


def track(state: TurnsState, conv, chain: List[str], ts: float, forward: bool, length: int,
          frame: int, record_types: Iterable[object], *, skip: bool, loss: bool) -> None:
    """One TCP segment. ``skip``: keep-alive or a copy; ``loss``: retransmission."""
    turn = conv.turn
    if turn.ignored:
        return
    if not _NOT_REQUEST_RESPONSE.isdisjoint(chain):
        turn.ignored, turn.req_ts, turn.resp_ts = True, None, None
        return
    if loss:
        turn.lossy = True
    if skip or loss or not length:
        return
    if "tls" in chain:
        if not turn.tls:  # a first segment without the TLS layer may have started a turn
            turn.tls, turn.tls_ts = True, ts
            _clear(turn)
        if not turn.started:
            turn.started = _APPLICATION_DATA in _content_types(record_types)
            if not turn.started:
                turn.tls_last_ts = ts
            elif forward == _client_is_src(conv):  # TLS 1.2: this is already a request
                turn.tls_done_ts = turn.tls_last_ts or ts
    if turn.tls and not turn.started:
        return
    if turn.tls and turn.tls_done_ts is None and forward == _client_is_src(conv):
        turn.tls_done_ts = ts  # TLS 1.3: the client's Finished

    if forward == _client_is_src(conv):
        if turn.resp_ts is not None:
            busy = ts - turn.resp_last_ts <= max(conv.initial_rtt or 0.0, config.TURN_BUSY_S)
            if turn.tls and length <= _SMALL_RECORD and busy:
                return
            finish(state, conv)
        if turn.req_ts is None:
            turn.lossy = False
        elif (ts - turn.req_ts >= config.TURN_UNPROMPTED_S
              # A pause between the handshake's last message and the request.
              and not (turn.tls and turn.turns == 0 and turn.req_bytes <= _FINISHED_MAX)):
            turn.unprompted += 1
        turn.req_ts = ts
        turn.req_bytes += length
    elif turn.req_ts is not None:
        if turn.resp_ts is not None and ts - turn.resp_last_ts >= config.TURN_UNPROMPTED_S:
            turn.unprompted += 1
        if turn.resp_ts is None or (turn.tls and turn.turns == 0
                                    and turn.resp_bytes < _FIRST_ANSWER_NOISE):
            turn.resp_ts, turn.resp_frame = ts, frame
        turn.resp_bytes += length
        turn.resp_last_ts = ts


def _clear(turn: TurnState) -> None:
    turn.req_ts = turn.resp_ts = None
    turn.req_bytes = turn.resp_bytes = 0
    turn.lossy = False


def finish(state: TurnsState, conv) -> None:
    """Close the current turn and keep its response time."""
    turn = conv.turn
    if turn.req_ts is None or turn.resp_ts is None:
        return
    # Only the handshake's last message was "asked": the answer is a ticket.
    handshake_only = (turn.tls and turn.turns == 0 and turn.req_bytes <= _FINISHED_MAX
                      and turn.resp_bytes < _FIRST_ANSWER_NOISE)
    if not handshake_only:
        turn.turns += 1
        wait = turn.resp_ts - turn.req_ts
        if 0 <= wait <= config.TURN_MAX_WAIT_S:
            turn.wait_s += wait
            turn.receive_s += max(0.0, turn.resp_last_ts - turn.resp_ts)
            if wait > turn.slowest_s:
                turn.slowest_s, turn.slowest_frame = wait, turn.resp_frame
        if not turn.lossy and 0 <= wait <= config.TURN_MAX_WAIT_S:
            _keep(state, conv, wait)
    _clear(turn)


def _keep(state: TurnsState, conv, wait: float) -> None:
    key = server_end(conv)
    service = state.services.get(key)
    if service is None:
        if len(state.services) >= config.MAX_TURN_SERVICES:
            state.truncated = True
            return
        service = state.services[key] = ServiceTurns()
    service.tls = service.tls or conv.turn.tls
    if state.samples >= config.MAX_TURN_SAMPLES:
        state.truncated = True
        return
    state.samples += 1
    service.samples.append((conv.turn.resp_ts, wait, conv.stream_id, conv.turn.resp_frame))


def takes_turns(turn: TurnState) -> bool:
    """False when the two sides talk on their own (chat, P2P, feeds)."""
    return not turn.ignored and turn.unprompted <= config.TURN_MAX_UNPROMPTED_SHARE * turn.turns


def unanswered_since(turn: TurnState) -> Optional[float]:
    """When the last request was sent, if nothing came back. Call after ``finish``."""
    if turn.req_ts is None or turn.resp_ts is not None:
        return None
    if turn.tls and turn.req_bytes <= (_SMALL_RECORD if turn.turns else _FINISHED_MAX):
        return None  # close_notify, or a handshake with no request after it
    return turn.req_ts


def drop_push_conversations(state: TurnsState, convs: Dict[int, object]) -> None:
    """Forget conversations where the two sides do not take turns (chat, P2P, feeds)."""
    push = {stream for stream, conv in convs.items()
            if conv.turn.unprompted > config.TURN_MAX_UNPROMPTED_SHARE * conv.turn.turns}
    for service in state.services.values():
        service.samples = [s for s in service.samples if s[2] not in push]


def _p95(values: List[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _thin(points: list, limit: int) -> list:
    """The slowest answers always, and an even sample of the rest."""
    if len(points) <= limit:
        return points
    ranked = sorted(points, key=lambda p: -p.wait_ms)
    slowest, rest = ranked[:limit // 3], sorted(ranked[limit // 3:], key=lambda p: p.t)
    room = limit - len(slowest)
    return slowest + [rest[i * len(rest) // room] for i in range(room)]


def build(state: TurnsState, rtts: Dict[Tuple[str, int], List[float]], names: Dict[Tuple[str, int], str],
          first_ts: float) -> ResponseTimes:
    services: List[ServiceTiming] = []
    points: List[ResponsePoint] = []
    ranked = sorted(state.services.items(), key=lambda kv: -sum(s[1] for s in kv[1].samples))
    for key, service in ranked[:config.MAX_TURN_ROWS]:
        waits = [s[1] for s in service.samples]
        if not waits:
            continue
        rtt = rtts.get(key)
        index = len(services)
        services.append(ServiceTiming(
            server=key[0], port=key[1], name=names.get(key), encrypted=service.tls,
            responses=len(waits),
            median_ms=round(median(waits) * 1000, 1), p95_ms=round(_p95(waits) * 1000, 1),
            max_ms=round(max(waits) * 1000, 1),
            network_ms=round(median(rtt) * 1000, 1) if rtt else None,
        ))
        points += [ResponsePoint(service=index, t=round(max(0.0, ts - first_ts), 6),
                                 wait_ms=round(wait * 1000, 1), stream_id=stream, frame=frame)
                   for ts, wait, stream, frame in service.samples]
    thinned = _thin(points, config.MAX_TURN_POINTS)
    return ResponseTimes(services=services, points=sorted(thinned, key=lambda p: p.t),
                         total_points=len(points))
