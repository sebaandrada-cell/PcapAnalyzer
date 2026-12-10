"""TCP graph of one conversation: throughput, bytes in flight and window.

Wireshark's "TCP Stream Graphs" answer one question at a glance: what limits
this transfer? Two series are enough for it:

* throughput per direction over time;
* bytes in flight against the window the receiver advertises. When the
  sender keeps the receiver's window full, the receiver (its buffer or its
  application) is the limit. When there are many retransmissions, the
  network is. When neither, the sender does not fill the window: its
  application sends slowly, or congestion control holds it back on a long
  or lossy path.

One tshark run over the capture, filtered to the stream (tshark still
dissects every packet, so the TCP analysis stays right). Headers only.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .. import config
from ..models import AnalysisResult, StreamGraph, StreamGraphDirection, StreamGraphPoint
from ..tshark import field as fget, field_bool, iter_packets

GRAPH_FIELDS = [
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.len", "tcp.window_size",
    "tcp.window_size_scalefactor", "tcp.analysis.bytes_in_flight",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.zero_window",
]


@dataclass
class _Pkt:
    ts: float
    forward: bool  # sent by endpoint a (the first packet's source)
    length: int
    window: Optional[int]
    in_flight: Optional[int]
    retrans: bool
    zero_window: bool


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def _float(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except ValueError:
        return None


def build_stream_graph(
    tshark_path: str, pcap_path: str, analysis: AnalysisResult, stream: int,
) -> Optional[StreamGraph]:
    """The graph of TCP stream ``stream``, or None when it has no packet."""
    pkts: List[_Pkt] = []
    a = b = ""
    scaling_unknown = False
    truncated = False
    packets = iter_packets(
        tshark_path, pcap_path, timeout_s=config.PACKET_QUERY_TIMEOUT_S,
        display_filter="tcp.stream eq %d" % int(stream), fields=GRAPH_FIELDS,
        decode_as=analysis.decode_as,
    )
    try:
        for layers in packets:
            ts = _float(fget(layers, "frame.time_epoch"))
            src = fget(layers, "ip.src") or fget(layers, "ipv6.src")
            dst = fget(layers, "ip.dst") or fget(layers, "ipv6.dst")
            if ts is None or not src or not dst:
                continue
            here = "%s:%s" % (src, fget(layers, "tcp.srcport"))
            if not a:
                a, b = here, "%s:%s" % (dst, fget(layers, "tcp.dstport"))
            if len(pkts) >= config.TCPGRAPH_MAX_PACKETS:
                truncated = True
                break
            scale = _int(fget(layers, "tcp.window_size_scalefactor"))
            if scale == -1:
                # tshark: -1 unknown (handshake not captured, windows are raw
                # values); -2 means scaling is simply not in use.
                scaling_unknown = True
            pkts.append(_Pkt(
                ts=ts,
                forward=here == a,
                length=_int(fget(layers, "tcp.len")) or 0,
                window=_int(fget(layers, "tcp.window_size")),
                in_flight=_int(fget(layers, "tcp.analysis.bytes_in_flight")),
                retrans=field_bool(layers, "tcp.analysis.retransmission")
                or field_bool(layers, "tcp.analysis.fast_retransmission"),
                zero_window=field_bool(layers, "tcp.analysis.zero_window"),
            ))
    finally:
        packets.close()
    if not pkts:
        return None
    return _build(stream, a, b, pkts, analysis, scaling_unknown, truncated)


def _build(stream: int, a: str, b: str, pkts: List[_Pkt], analysis: AnalysisResult,
           scaling_unknown: bool, truncated: bool) -> StreamGraph:
    capture_start = analysis.summary.start_time_epoch or pkts[0].ts
    first, last = pkts[0].ts, pkts[-1].ts
    duration = max(last - first, 0.0)
    buckets = max(1, config.TCPGRAPH_BUCKETS)
    width = max(duration / buckets, 0.001)
    count = min(buckets, int(duration / width) + 1)
    points = [StreamGraphPoint(t=round(first - capture_start + i * width, 6)) for i in range(count)]
    sent = [[0, 0] for _ in range(count)]  # bytes a->b, b->a per bucket

    # Window advertised by each side, as last seen: the receiver's window is
    # what limits the other side's data.
    window_of = {True: None, False: None}  # forward -> window advertised by that sender
    stats = {d: {"bytes": 0, "data": 0, "retrans": 0, "zero": 0, "full": 0, "compared": 0, "max_if": 0}
             for d in (True, False)}
    for p in pkts:
        index = min(count - 1, int((p.ts - first) / width))
        point = points[index]
        if p.window is not None:
            window_of[p.forward] = p.window
        if p.zero_window:
            stats[p.forward]["zero"] += 1
        if p.length <= 0:
            continue
        st = stats[p.forward]
        st["bytes"] += p.length
        st["data"] += 1
        sent[index][0 if p.forward else 1] += p.length
        if p.retrans:
            st["retrans"] += 1
            if p.forward:
                point.ab_retrans += 1
            else:
                point.ba_retrans += 1
        receiver_window = window_of[not p.forward]
        if p.in_flight is not None:
            st["max_if"] = max(st["max_if"], p.in_flight)
            if p.forward:
                point.ab_in_flight = max(point.ab_in_flight or 0, p.in_flight)
            else:
                point.ba_in_flight = max(point.ba_in_flight or 0, p.in_flight)
        if receiver_window is not None:
            if p.forward:
                point.ab_window = receiver_window if point.ab_window is None else min(point.ab_window, receiver_window)
            else:
                point.ba_window = receiver_window if point.ba_window is None else min(point.ba_window, receiver_window)
    for point, (ab, ba) in zip(points, sent):
        point.ab_bps = round(ab * 8 / width, 1)
        point.ba_bps = round(ba * 8 / width, 1)
        # Per bucket with data: did the sender reach the receiver's window?
        for forward, sent_bytes, in_flight, window in (
            (True, ab, point.ab_in_flight, point.ab_window),
            (False, ba, point.ba_in_flight, point.ba_window),
        ):
            if sent_bytes and in_flight is not None and window:
                stats[forward]["compared"] += 1
                if in_flight >= config.TCPGRAPH_WINDOW_FULL_RATIO * window:
                    stats[forward]["full"] += 1

    def direction(forward: bool) -> StreamGraphDirection:
        st = stats[forward]
        data = st["data"]
        loss_pct = round(100.0 * st["retrans"] / data, 2) if data else 0.0
        full_share = st["full"] / st["compared"] if st["compared"] else 0.0
        if data < config.TCPGRAPH_MIN_DATA_PACKETS:
            verdict = "few_data"
        elif loss_pct >= config.TCPGRAPH_LOSS_PCT:
            verdict = "loss"
        elif stats[not forward]["zero"] or full_share >= config.TCPGRAPH_WINDOW_LIMITED_SHARE:
            verdict = "receiver_window"
        else:
            verdict = "sender"
        return StreamGraphDirection(
            bytes=st["bytes"],
            data_packets=data,
            avg_bps=round(st["bytes"] * 8 / duration, 1) if duration > 0 else 0.0,
            max_in_flight=st["max_if"],
            retransmissions=st["retrans"],
            loss_pct=loss_pct,
            window_full_pct=round(100.0 * full_share, 1),
            zero_window=stats[not forward]["zero"],
            verdict=verdict,
        )

    return StreamGraph(
        stream=int(stream),
        a=a,
        b=b,
        start=round(first - capture_start, 6),
        duration=round(duration, 6),
        bucket_s=round(width, 6),
        a_to_b=direction(True),
        b_to_a=direction(False),
        points=points,
        window_scaling_unknown=scaling_unknown,
        truncated=truncated,
    )
