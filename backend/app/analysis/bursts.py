"""Load at a finer grain than the per-second graph: broadcast storms and
microbursts (a full link for a few milliseconds inside a quiet second)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .. import config
from ..tshark import field as fget, field_present

_BROADCAST = "ff:ff:ff:ff:ff:ff"
_SLICE_S = 0.1  # what is kept
_BIN_S = 0.01  # where the peak is measured
_LOSS = ("tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.lost_segment")


@dataclass
class Slice:
    bytes: int = 0
    peak: int = 0  # bytes in its busiest 10 ms
    tcp_data: bool = False
    loss: bool = False


@dataclass
class BurstState:
    broadcast_per_second: Dict[int, int] = field(default_factory=dict)
    broadcast_senders: Dict[str, int] = field(default_factory=dict)
    broadcast_seen: Dict[tuple, int] = field(default_factory=dict)  # frame -> copies
    broadcast_repeated: int = 0
    slices: Dict[int, Slice] = field(default_factory=dict)
    truncated: bool = False
    bin_index: int = -1
    bin_bytes: int = 0


def track_broadcast(state: BurstState, layers: dict, chain: List[str], src: Optional[str],
                    dst: Optional[str], second: int) -> None:
    """Broadcast other than ARP, which has its own finding (arp_storm)."""
    if "arp" in chain or fget(layers, "eth.dst") != _BROADCAST:
        return
    if second in state.broadcast_per_second or len(state.broadcast_per_second) < config.MAX_TIME_SERIES_BUCKETS:
        state.broadcast_per_second[second] = state.broadcast_per_second.get(second, 0) + 1
    mac = fget(layers, "eth.src") or "?"
    if mac in state.broadcast_senders or len(state.broadcast_senders) < config.MAX_ARP_STORM_SENDERS:
        state.broadcast_senders[mac] = state.broadcast_senders.get(mac, 0) + 1
    ip_id = fget(layers, "ip.id")
    if not ip_id or set(ip_id) <= set("0x"):
        return  # nothing tells a copy from a new frame
    frame = (mac, src, dst, ip_id, fget(layers, "udp.srcport"), fget(layers, "frame.len"))
    copies = state.broadcast_seen.get(frame)
    if copies is not None:
        state.broadcast_seen[frame] = copies + 1
        state.broadcast_repeated += 1
    elif len(state.broadcast_seen) < config.MAX_BROADCAST_FRAMES:
        state.broadcast_seen[frame] = 1


def track_load(state: BurstState, layers: dict, chain: List[str], length: int, offset: float) -> None:
    if offset < 0 or state.truncated:
        return
    number = int(offset / _SLICE_S)
    current = state.slices.get(number)
    if current is None:
        if len(state.slices) >= config.MAX_LOAD_SLICES:
            state.truncated = True
            return
        current = state.slices[number] = Slice()
    index = int(offset / _BIN_S)
    if index != state.bin_index:
        state.bin_index, state.bin_bytes = index, 0
    state.bin_bytes += length
    current.bytes += length
    current.peak = max(current.peak, state.bin_bytes)
    if "tcp" in chain and "icmp" not in chain and "icmpv6" not in chain:
        if (fget(layers, "tcp.len") or "0") != "0":
            current.tcp_data = True
        if any(field_present(layers, name) for name in _LOSS):
            current.loss = True


@dataclass
class BurstLoss:
    bursts: int  # separate bursts
    peak_mbps: float  # busiest 10 ms
    second_mbps: float  # the same moment averaged over a second
    average_mbps: float
    near: int  # slices with TCP data next to a burst...
    near_loss: int  # ... that also show loss
    calm: int
    calm_loss: int


def burst_loss(state: BurstState, duration: float) -> Optional[BurstLoss]:
    """Loss that comes with the bursts, compared with the rest of the capture.

    A burst alone means little: any download sends at link speed for a moment.
    It matters when packets get lost next to the bursts and hardly ever
    elsewhere, so both kinds of moment must carry enough TCP data.
    """
    if state.truncated or duration <= 0:
        return None
    average = sum(s.bytes for s in state.slices.values()) / duration
    limit = max(config.BURST_MIN_MBPS * 1e6 / 8, config.BURST_MIN_RATIO * average) * _BIN_S
    hot = {n for n, s in state.slices.items() if s.peak >= limit}
    if not hot:
        return None
    near = {n + step for n in hot for step in range(config.BURST_AFTER_SLICES + 1)}
    seen = {True: [0, 0], False: [0, 0]}
    for number, current in state.slices.items():
        if current.tcp_data:
            row = seen[number in near]
            row[0] += 1
            row[1] += current.loss
    (near_all, near_loss), (calm_all, calm_loss) = seen[True], seen[False]
    if near_loss < config.BURST_MIN_LOSSES or calm_all < config.BURST_MIN_CALM_SLICES:
        return None
    if near_loss / near_all < config.BURST_LOSS_RATIO * max(calm_loss, 1) / calm_all:
        return None
    top = max(hot, key=lambda n: state.slices[n].peak)
    second = sum(state.slices[n].bytes for n in range(top - 5, top + 5) if n in state.slices)
    return BurstLoss(
        bursts=sum(1 for n in hot if n - 1 not in hot),
        peak_mbps=state.slices[top].peak * 8 / _BIN_S / 1e6, second_mbps=second * 8 / 1e6,
        average_mbps=average * 8 / 1e6, near=near_all, near_loss=near_loss,
        calm=calm_all, calm_loss=calm_loss)
