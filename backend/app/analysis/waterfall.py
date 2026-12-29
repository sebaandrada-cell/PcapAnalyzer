"""Where the time of each TCP connection went, like a browser's network view.

Name lookup, connection set-up, TLS handshake, waiting for the server and
receiving, read from packet times alone, so encrypted traffic counts too.

Approximations, all of them told to the reader:

* The waits of a conversation are added up; the pauses in which the client had
  asked for nothing belong to no phase.
* HTTP/2 mixes several requests in one connection, and the wait is that of the
  group, not of each one.
* Protocols without request and answer (SSH, push) get no wait or receive time.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from .. import config
from ..models import ConnectionTiming, Waterfall
from .turns import takes_turns, unanswered_since


def _ms(seconds: float) -> float:
    return round(max(0.0, seconds) * 1000, 1)


def _lookups(state) -> Dict[Tuple[str, str], List[int]]:
    """Answered lookups by (client, address they returned), in capture order."""
    found: Dict[Tuple[str, str], List[int]] = {}
    for index, exchange in enumerate(state.dns_answered):
        for address in exchange.addresses:
            found.setdefault((exchange.client, address), []).append(index)
    return found


def _lookup_before(state, lookups, used: Set[int], conv) -> Optional[Any]:
    """The lookup this connection was waiting for: its answer came just before
    the SYN. Only the first connection waited for it."""
    for index in reversed(lookups.get((conv.src, conv.dst), ())):
        exchange = state.dns_answered[index]
        gap = conv.syn_ts - exchange.answer_ts
        if gap < 0:
            continue
        if gap > config.WATERFALL_DNS_GAP_S or index in used:
            return None
        used.add(index)
        return exchange
    return None


def _row(state, conv, lookup, fatal: Set[int], first_ts: float) -> Optional[ConnectionTiming]:
    turn = conv.turn
    outcome = "ok"
    tls = wait = receive = None
    if conv.synack_ts is not None:
        connect = conv.synack_ts - conv.syn_ts
    elif conv.bytes_rev and conv.rst_ts is not None and not conv.payload_bytes:
        connect, outcome = conv.rst_ts - conv.syn_ts, "refused"
    elif conv.packets == conv.syn_count:
        connect, outcome = conv.last_ts - conv.syn_ts, "no_answer"
    else:
        return None  # the capture misses the server's side
    session = state.tls_sessions.get(conv.stream_id)
    if turn.tls_ts is not None:
        done = turn.tls_done_ts
        if done is None and not turn.started:
            if conv.stream_id in fatal:
                outcome, done = "tls_failed", turn.tls_last_ts
            elif session is not None and not (session.cipher or session.negotiated):
                outcome, done = "tls_no_answer", conv.last_ts
        if done is None:  # nothing was asked after the handshake: a spare connection
            done = turn.tls_last_ts
        if done > turn.tls_ts:  # else the handshake is not in the capture
            tls = done - turn.tls_ts
    if takes_turns(turn):
        since = unanswered_since(turn)
        pending = conv.last_ts - since if since is not None else 0.0
        if pending >= config.WATERFALL_UNANSWERED_S:
            outcome = "unanswered"
        else:
            pending = 0.0
        if turn.turns or pending:
            wait, receive = turn.wait_s + pending, turn.receive_s
    phases = [lookup.latency_s if lookup else None, connect, tls, wait, receive]
    dns_ms, connect_ms, tls_ms, wait_ms, receive_ms = (None if p is None else _ms(p) for p in phases)
    return ConnectionTiming(
        stream_id=conv.stream_id, client=conv.src, server=conv.dst, port=conv.dst_port,
        name=(session.sni if session else None) or (lookup.name if lookup else None)
        or state.resolved.get(conv.dst),
        start_s=round(max(0.0, conv.syn_ts - first_ts), 6),
        dns_ms=dns_ms, connect_ms=connect_ms, tls_ms=tls_ms, wait_ms=wait_ms, receive_ms=receive_ms,
        total_ms=round(sum(p for p in (dns_ms, connect_ms, tls_ms, wait_ms, receive_ms) if p), 1),
        answers=turn.turns if wait is not None else 0,
        slowest_frame=turn.slowest_frame or None if wait is not None else None,
        outcome=outcome,
    )


def build(state) -> Waterfall:
    """Call once every turn is finished."""
    first_ts = state.first_ts if state.first_ts is not None else 0.0
    lookups = _lookups(state)
    used: Set[int] = set()
    fatal = {a.stream_id for a in state.tls_alerts if a.level == 2 and a.stream_id is not None}
    convs = [c for c in state.tcp_convs.values() if c.syn_ts is not None and c.fwd_syn_sent]
    rows = []
    for conv in sorted(convs, key=lambda c: c.syn_ts):
        row = _row(state, conv, _lookup_before(state, lookups, used, conv), fatal, first_ts)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda r: (-r.total_ms, r.start_s))
    return Waterfall(connections=rows[:config.MAX_WATERFALL_ROWS], total=len(rows))
