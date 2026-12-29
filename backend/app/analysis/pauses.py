"""Time lost between packets: idle connections cut, delayed-ACK stalls, outages.

Most detectors look at what a packet says; these look at the silence around it.

* Idle cut: a conversation is quiet for a long time, one side sends again and
  the answer is a RST, or nothing at all. That is what a firewall or NAT that
  forgot the session looks like. A side that closes an idle connection by
  itself (its RST or FIN comes without new data from the peer) is normal.
* Delayed-ACK stall: a small segment waits ~200 ms for a bare ACK and the next
  data leaves right after it (Nagle's algorithm meeting delayed ACKs).
* Periodic outage: every conversation goes quiet at once, at regular intervals.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from statistics import mean, median, pstdev
from typing import Dict, List, Optional

from .. import config


@dataclass
class PauseState:
    """Per TCP conversation."""

    last_ts: Optional[float] = None
    closed: bool = False  # FIN or RST seen
    # After the last long silence: how long it was, who spoke first, what followed.
    idle_s: float = 0.0
    idle_forward: bool = False
    idle_end_ts: float = 0.0
    idle_sent: int = 0  # segments with data or keep-alives of the side that woke up
    idle_answered: bool = False
    idle_reset: bool = False
    survived_s: float = 0.0  # longest silence after which the peer still answered
    # Delayed-ACK tracking: the small segment waiting for its ACK, then the ACK.
    small_ts: Optional[float] = None
    small_forward: bool = False
    acked_ts: Optional[float] = None
    ack_wait_s: float = 0.0
    stalls: int = 0
    waited_s: float = 0.0  # ACK waits as captured
    stalled_s: float = 0.0  # the same, minus one round trip each: time lost for sure


@dataclass
class IdleCut:
    how: str  # "reset" or "silent"
    idle_s: float


@dataclass
class SilenceState:
    """Gaps where the whole capture is quiet: (start, end), whole capture."""

    last_ts: Optional[float] = None
    gaps: List[tuple] = field(default_factory=list)
    truncated: bool = False


def track_silence(state: SilenceState, ts: float) -> None:
    if state.last_ts is not None and ts - state.last_ts >= config.OUTAGE_MIN_S:
        if len(state.gaps) < config.MAX_OUTAGE_GAPS:
            state.gaps.append((state.last_ts, ts))
        else:
            state.truncated = True
    if state.last_ts is None or ts > state.last_ts:
        state.last_ts = ts


def track(pause: PauseState, ts: float, forward: bool, length: int, *, ack: bool, syn: bool,
          fin: bool, reset: bool, keep_alive: bool, retransmission: bool, mss: Optional[int],
          rtt_s: Optional[float]) -> None:
    """One TCP segment of the conversation, in capture order."""
    gap = ts - pause.last_ts if pause.last_ts is not None else 0.0
    if gap >= config.IDLE_CUT_MIN_S and not pause.closed:
        _end_idle(pause)
        pause.idle_s, pause.idle_forward, pause.idle_end_ts = gap, forward, ts
        pause.idle_sent, pause.idle_answered, pause.idle_reset = 0, False, False
    if pause.idle_s and not pause.closed:
        if forward == pause.idle_forward:
            if (length or keep_alive) and not reset and not fin:
                pause.idle_sent += 1
        elif reset:
            pause.idle_reset = ts - pause.idle_end_ts <= config.IDLE_CUT_RESET_WINDOW_S
            pause.idle_answered = not pause.idle_reset
        else:
            pause.idle_answered = True
    _track_delayed_ack(pause, ts, forward, length, ack and not (syn or fin or reset),
                       keep_alive or retransmission, mss, rtt_s)
    if fin or reset:
        pause.closed = True
    pause.last_ts = ts if pause.last_ts is None else max(ts, pause.last_ts)


def _end_idle(pause: PauseState) -> None:
    if pause.idle_s and pause.idle_answered:
        pause.survived_s = max(pause.survived_s, pause.idle_s)


def _track_delayed_ack(pause: PauseState, ts: float, forward: bool, length: int, plain: bool,
                       ignore: bool, mss: Optional[int], rtt_s: Optional[float]) -> None:
    if ignore or not plain:
        pause.small_ts = pause.acked_ts = None
        return
    rtt = rtt_s or 0.0
    if pause.acked_ts is not None:
        # The next data must leave as soon as the ACK lets it: at once in a
        # capture taken at the sender, one round trip later at the receiver.
        if length and forward == pause.small_forward and ts - pause.acked_ts <= rtt + config.DELACK_RELEASE_S:
            pause.stalls += 1
            pause.waited_s += pause.ack_wait_s
            pause.stalled_s += max(0.0, pause.ack_wait_s - rtt)
        pause.acked_ts = None
    if length:
        small = mss is None or length < mss
        pause.small_ts, pause.small_forward = (ts if small else None), forward
    elif pause.small_ts is not None and forward != pause.small_forward:
        wait = ts - pause.small_ts
        if config.DELACK_MIN_S <= wait - rtt <= config.DELACK_MAX_S:
            pause.acked_ts, pause.ack_wait_s = ts, wait
        pause.small_ts = None


def idle_cut(pause: PauseState) -> Optional[IdleCut]:
    """How the last long silence ended, when it ended badly."""
    if not pause.idle_s or not pause.idle_sent:
        return None
    if pause.idle_reset and not pause.idle_answered:
        return IdleCut("reset", pause.idle_s)
    if not pause.idle_answered and pause.idle_sent >= config.IDLE_CUT_MIN_UNANSWERED:
        return IdleCut("silent", pause.idle_s)
    return None


def longest_survived(pause: PauseState) -> float:
    return max(pause.survived_s, pause.idle_s if pause.idle_s and pause.idle_answered else 0.0)


@dataclass
class PeriodicOutage:
    outages: List[tuple]  # (start, end)
    period_s: float
    typical_s: float
    conversations: int  # alive on both sides of some outage


def periodic_outage(silence: SilenceState, buckets: Dict[int, List[int]], spans: List[tuple],
                    first_ts: float, last_ts: float) -> Optional[PeriodicOutage]:
    """Regular silences in a capture that is otherwise busy.

    ``buckets`` are the packets per second of the capture and ``spans`` the
    (first, last) times of each conversation. Traffic that is itself sporadic
    (a poll every minute) is not an outage: the capture must be busy most of
    the time, and busy enough for the silence not to be chance.
    """
    gaps = silence.gaps
    if silence.truncated or len(gaps) < config.OUTAGE_MIN_COUNT:
        return None
    duration = last_ts - first_ts
    quiet = sum(end - start for start, end in gaps)
    busy = duration - quiet
    if busy <= 0 or busy / duration < config.OUTAGE_MIN_BUSY_SHARE:
        return None
    rates = sorted(values[0] for values in buckets.values())
    if not rates or len(rates) < config.OUTAGE_MIN_BUSY_SHARE * busy:
        return None
    typical = median(end - start for start, end in gaps)
    if median(rates) * typical < config.OUTAGE_MIN_MISSING_PACKETS:
        return None
    starts = [start for start, _ in gaps]
    steps = [b - a for a, b in zip(starts, starts[1:])]
    period = mean(steps)
    if pstdev(steps) > config.OUTAGE_MAX_JITTER * period:
        return None
    alive = sum(1 for begin, end in spans if any(begin < a and end > b for a, b in gaps))
    if alive < config.OUTAGE_MIN_CONVS:
        return None
    return PeriodicOutage(outages=gaps, period_s=period, typical_s=typical, conversations=alive)
