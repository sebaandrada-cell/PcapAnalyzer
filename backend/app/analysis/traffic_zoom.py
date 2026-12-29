"""The traffic chart, closer: buckets down to the microsecond of a time window.

The analysis keeps one bucket per second. A burst that fills a switch buffer
lasts a few milliseconds and is invisible there, so this reads again only the
packets of the window asked for and splits them into a few hundred buckets.
"""
from __future__ import annotations

import math
from typing import Dict, List, Optional, Set, Tuple

from .. import config
from ..models import AnalysisResult, TrafficBucket, TrafficWindow
from ..tshark import field as fget, field_present, iter_packets

ZOOM_FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
]


def nice_width(span: float) -> float:
    """Smallest 1-2-5 step that covers the window in TRAFFIC_ZOOM_BUCKETS or fewer."""
    raw = span / max(1, config.TRAFFIC_ZOOM_BUCKETS)
    power = 10.0 ** math.floor(math.log10(raw))
    step = next((m for m in (1, 2, 5, 10) if m * power >= raw * (1 - 1e-9)), 10)
    return float("%.1g" % (step * power))


def frame_range(analysis: AnalysisResult, start: float, end: float) -> Optional[Tuple[int, int]]:
    """First and last frame number that may fall in the window."""
    inside = [p for p in analysis.time_series if p.t + 1 > start and p.t <= end and p.first_frame]
    if not inside:
        return None
    return min(p.first_frame for p in inside), max(p.last_frame for p in inside)


def build_traffic_window(tshark_path: str, pcap_path: str, analysis: AnalysisResult,
                         start: float, end: float) -> TrafficWindow:
    """Packets, bytes and retransmissions of ``[start, end)``, seconds from the capture start."""
    width = nice_width(end - start)
    count = max(1, math.ceil((end - start) / width - 1e-9))
    result = TrafficWindow(start=start, end=end, width=width)
    frames = frame_range(analysis, start, end)
    if frames is None or analysis.summary.start_time_epoch is None:
        return result
    first_ts = analysis.summary.start_time_epoch
    copies: Set[int] = set(analysis._duplicate_frames)
    buckets: Dict[int, List[int]] = {}
    seen = 0
    packets = iter_packets(
        tshark_path, pcap_path, timeout_s=config.PACKET_QUERY_TIMEOUT_S,
        display_filter="frame.number >= %d && frame.number <= %d" % frames, fields=ZOOM_FIELDS,
        decode_as=analysis.decode_as,
    )
    try:
        for layers in packets:
            try:
                number = int(fget(layers, "frame.number") or 0)
                offset = float(fget(layers, "frame.time_epoch") or 0) - first_ts
                length = int(fget(layers, "frame.len") or 0)
            except ValueError:
                continue
            last = number >= frames[1]
            if start <= offset < end:
                seen += 1
                if seen > config.TRAFFIC_ZOOM_MAX_PACKETS:
                    result.truncated = True
                    break
                bucket = buckets.setdefault(min(count - 1, int((offset - start) / width)),
                                            [0, 0, 0, number, number])
                bucket[0] += 1
                bucket[1] += length
                if (number not in copies
                        and not field_present(layers, "tcp.analysis.spurious_retransmission")
                        and (field_present(layers, "tcp.analysis.retransmission")
                             or field_present(layers, "tcp.analysis.fast_retransmission"))):
                    bucket[2] += 1
                bucket[3], bucket[4] = min(bucket[3], number), max(bucket[4], number)
            if last:
                break  # nothing of the window comes later: do not read the rest
    finally:
        packets.close()
    result.buckets = [
        TrafficBucket(t=round(start + index * width, 9), packets=v[0], bytes=v[1], retransmissions=v[2],
                      first_frame=v[3], last_frame=v[4])
        for index, v in sorted(buckets.items())]
    return result
