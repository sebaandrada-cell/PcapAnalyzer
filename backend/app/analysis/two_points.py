"""Two captures of the same problem taken at two points (for example on each
side of a firewall): which packets went past one point and never reached the
other, how much delay the stretch between them adds, and what a device in
between rewrites (NAT, MSS, window scaling, DSCP, sequence numbers).

Packets are matched by what survives the trip: without NAT the 5-tuple, IP ID,
length, TCP flags and sequence number; through NAT the IP ID or the TCP
sequence and acknowledgement numbers with the length and flags. The two
captures may come from machines whose clocks differ: the offset is worked out
from conversations seen in both directions (the delay is the same both ways,
so half the difference of the two medians is the delay and half the sum the
clock offset). Only the time both captures cover is compared.
"""
from __future__ import annotations

import os
import statistics
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Iterable, List, Optional, Tuple

from .. import config
from ..crash_repair import extract_frame, is_repairable, repair
from ..models import (
    TwoPointCapture,
    TwoPointDirection,
    TwoPointFlow,
    TwoPointOnlyFlow,
    TwoPointResult,
)
from ..tshark import TsharkCrashError, TsharkError, iter_packets
from ..tshark import field as tfield

FIELDS = [
    "frame.number", "frame.time_epoch",
    "ip.src", "ip.dst", "ip.id", "ip.proto", "ip.len", "ip.ttl", "ip.dsfield.dscp",
    "ipv6.src", "ipv6.dst", "ipv6.nxt", "ipv6.plen", "ipv6.hlim",
    "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.ack_raw", "tcp.len", "tcp.flags",
    "tcp.options.mss_val", "tcp.options.wscale.shift",
    "udp.srcport", "udp.dstport", "udp.length",
]

# What a pass needs to reach the fields above. A packet that crashes tshark almost
# always does so in an application protocol: with only these enabled it is read.
HEADER_PROTOCOLS = [
    "frame", "eth", "ethertype", "vlan", "ieee8021ad", "llc", "sll", "null", "raw",
    "ppp", "pppoes", "mpls", "gre", "erspan", "vxlan", "geneve", "radiotap", "wlan",
    "ip", "ipv6", "ipv6.hopopts", "ipv6.routing", "ipv6.fraghdr", "ipv6.dstopts",
    "tcp", "udp",
]

Endpoint = Tuple[str, int]


@dataclass
class Pkt:
    t: float
    proto: int
    src: str
    dst: str
    sport: int
    dport: int
    ip_id: Optional[int]
    ip_len: int
    ttl: Optional[int]
    dscp: Optional[int]
    seq: Optional[int]
    ack: Optional[int]
    l4len: int
    flags: int
    mss: Optional[int]
    wscale: Optional[int]
    match: Optional[int] = None  # index of the packet at the other point

    @property
    def flow(self) -> Tuple[int, Endpoint, Endpoint]:
        return (self.proto, (self.src, self.sport), (self.dst, self.dport))

    @property
    def conv(self) -> Tuple[int, Endpoint, Endpoint]:
        a, b = (self.src, self.sport), (self.dst, self.dport)
        return (self.proto, a, b) if a <= b else (self.proto, b, a)


def _int(value: Optional[str], base: int = 10) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(value, 16) if value.startswith("0x") else int(value, base)
    except (TypeError, ValueError):
        return None


def _packet(layers: dict) -> Optional[Pkt]:
    v6 = tfield(layers, "ip.src") is None
    src = tfield(layers, "ipv6.src" if v6 else "ip.src")
    dst = tfield(layers, "ipv6.dst" if v6 else "ip.dst")
    t = tfield(layers, "frame.time_epoch")
    if src is None or dst is None or t is None:
        return None
    is_tcp = tfield(layers, "tcp.srcport") is not None
    sport = _int(tfield(layers, "tcp.srcport" if is_tcp else "udp.srcport"))
    dport = _int(tfield(layers, "tcp.dstport" if is_tcp else "udp.dstport"))
    if sport is None or dport is None:
        return None
    l4len = (_int(tfield(layers, "tcp.len")) if is_tcp else _int(tfield(layers, "udp.length"))) or 0
    return Pkt(
        t=float(t),
        proto=6 if is_tcp else 17,
        src=src.lower(), dst=dst.lower(), sport=sport, dport=dport,
        ip_id=None if v6 else _int(tfield(layers, "ip.id")),
        ip_len=_int(tfield(layers, "ipv6.plen" if v6 else "ip.len")) or 0,
        ttl=_int(tfield(layers, "ipv6.hlim" if v6 else "ip.ttl")),
        dscp=None if v6 else _int(tfield(layers, "ip.dsfield.dscp")),
        seq=_int(tfield(layers, "tcp.seq_raw")) if is_tcp else None,
        ack=_int(tfield(layers, "tcp.ack_raw")) if is_tcp else None,
        l4len=l4len,
        flags=_int(tfield(layers, "tcp.flags")) or 0 if is_tcp else 0,
        mss=_int(tfield(layers, "tcp.options.mss_val")) if is_tcp else None,
        wscale=_int(tfield(layers, "tcp.options.wscale.shift")) if is_tcp else None,
    )


@dataclass
class PointPackets:
    """TCP/UDP packets of one capture, in time order."""

    packets: List[Pkt]
    cut: bool = False  # it had more than TWO_POINTS_MAX_PACKETS
    # Frames that crash tshark even when it only reads their headers.
    unreadable_frames: List[int] = field(default_factory=list)


def _read(tshark_path: str, path: str) -> Tuple[PointPackets, int]:
    """The packets, and the number of the frame where reading stopped (0 = the end)."""
    result = PointPackets(packets=[])
    stopped = 0
    gen = iter_packets(tshark_path, path, display_filter="tcp or udp", fields=FIELDS)
    try:
        for layers in gen:
            if len(result.packets) >= config.TWO_POINTS_MAX_PACKETS:
                result.cut = True
                stopped = _int(tfield(layers, "frame.number")) or 0
                break
            packet = _packet(layers)
            if packet is not None:
                result.packets.append(packet)
    finally:
        gen.close()
    return result, stopped


def _read_headers(tshark_path: str, path: str, frame: int, timeout_s: int) -> Optional[Pkt]:
    """One packet that crashes tshark, read without its application protocol."""
    single = extract_frame(tshark_path, path, frame, timeout_s)
    if single is None:
        return None
    try:
        for layers in iter_packets(tshark_path, single, timeout_s=timeout_s, fields=FIELDS,
                                   only_protocols=HEADER_PROTOCOLS):
            return _packet(layers)
    except TsharkError:
        pass
    finally:
        os.unlink(single)
    return None


def read_packets(tshark_path: str, path: str) -> PointPackets:
    """TCP/UDP packets of a capture (first TWO_POINTS_MAX_PACKETS).

    A packet that crashes tshark must not go missing here: at the other point it
    would look lost on the way. The rest is read from a copy without its content
    and its headers, all this comparison needs, are read apart.
    """
    try:
        result, _ = _read(tshark_path, path)
    except TsharkCrashError as crash:
        repaired = repair(tshark_path, path, fields=FIELDS) if is_repairable(crash) else None
        if repaired is None:
            raise
        try:
            result, stopped = _read(tshark_path, repaired.path)
        finally:
            os.unlink(repaired.path)
        deadline = time.monotonic() + config.TSHARK_TIMEOUT_S
        for frame in repaired.blanked_frames:
            if stopped and frame >= stopped:
                break
            remaining = int(deadline - time.monotonic())
            packet = _read_headers(tshark_path, path, frame, remaining) if remaining > 0 else None
            if packet is None:
                result.unreadable_frames.append(frame)
            else:
                result.packets.append(packet)
    result.packets.sort(key=lambda p: p.t)
    return result


# ------------------------------------------------------------------ matching

def _key_exact(p: Pkt):
    return (p.proto, p.src, p.sport, p.dst, p.dport, p.ip_id, p.l4len, p.flags, p.seq)


def _key_seq(p: Pkt):
    # Through NAT: addresses and ports change, TCP sequence numbers usually do not.
    if p.proto != 6 or p.seq is None:
        return None
    return (p.seq, p.ack, p.l4len, p.flags)


def _key_ipid(p: Pkt):
    # Through NAT with sequence randomisation: the IP ID usually survives.
    if p.ip_id in (None, 0):
        return None
    return (p.proto, p.ip_id, p.l4len, p.flags)


def _match_pass(a: List[Pkt], b: List[Pkt], key_fn, window: Optional[Tuple[float, float]]) -> int:
    """Pairs still unmatched packets with equal keys, in time order.

    ``window`` limits how far apart in time two packets may be (B time minus A
    time) once the clock offset is known; None accepts any distance."""
    pending: Dict[object, Deque[int]] = defaultdict(deque)
    for j, p in enumerate(b):
        if p.match is None:
            k = key_fn(p)
            if k is not None:
                pending[k].append(j)
    made = 0
    for i, p in enumerate(a):
        if p.match is not None:
            continue
        k = key_fn(p)
        if k is None or k not in pending:
            continue
        queue = pending[k]
        while queue:
            j = queue[0]
            delta = b[j].t - p.t
            if window is not None and delta < window[0]:
                queue.popleft()  # too early for this and every later A packet
                continue
            if window is not None and delta > window[1]:
                break
            queue.popleft()
            p.match = j
            b[j].match = i
            made += 1
            break
    return made


def _clear(a: List[Pkt], b: List[Pkt]) -> None:
    for p in a:
        p.match = None
    for p in b:
        p.match = None


def _estimate_offset(a: List[Pkt], b: List[Pkt]) -> Tuple[Optional[float], str, Dict[tuple, float]]:
    """Clock offset (B minus A) and, per directed flow at A, the median B-A delta."""
    deltas: Dict[tuple, List[float]] = defaultdict(list)
    for p in a:
        if p.match is not None:
            deltas[p.flow].append(b[p.match].t - p.t)
    medians = {flow: statistics.median(values) for flow, values in deltas.items()}
    offsets = []
    for (proto, src, dst), d_fwd in medians.items():
        d_rev = medians.get((proto, dst, src))
        if d_rev is not None and src < dst:
            offsets.append((d_fwd + d_rev) / 2)
    if offsets:
        return statistics.median(offsets), "both_directions", medians
    if medians:
        # One direction only: if packets lose TTL between A and B they went A->B,
        # so the smallest delta is the closest thing to the offset.
        return min(medians.values()), "one_direction", medians
    return None, "none", medians


# ------------------------------------------------------------------ result

def _direction(sent: List[Pkt], other: List[Pkt], lo: float, hi: float, offset: float) -> TwoPointDirection:
    """Packets of one A->B direction seen at A, inside the shared window."""
    inside = [p for p in sent if lo <= p.t <= hi]
    got = [p for p in inside if p.match is not None]
    delays = [(other[p.match].t - p.t - offset) * 1000 for p in got]
    return TwoPointDirection(
        sent=len(inside), received=len(got), lost=len(inside) - len(got),
        delay_ms=round(statistics.median(delays), 3) if delays else None,
    )


def _label(flow) -> str:
    proto, (src, sport), (dst, dport) = flow
    fmt = lambda ip, port: ("[%s]:%d" % (ip, port)) if ":" in ip else "%s:%d" % (ip, port)  # noqa: E731
    return "%s %s -> %s" % ("TCP" if proto == 6 else "UDP", fmt(src, sport), fmt(dst, dport))


def _changes(pairs: Iterable[Tuple[Pkt, Pkt]]) -> Tuple[List[str], Optional[int], Optional[Tuple[str, str]]]:
    """What the path rewrites, from matched (first point, second point) pairs."""
    changes = set()
    hops = []
    nat = None
    for first, second in pairs:
        if (first.src, first.sport, first.dst, first.dport) != (second.src, second.sport, second.dst, second.dport):
            changes.add("nat")
            if nat is None:
                nat = (_label(first.flow), _label(second.flow))
        if first.ttl is not None and second.ttl is not None:
            hops.append(first.ttl - second.ttl)
        if first.mss is not None and second.mss is not None and first.mss != second.mss:
            changes.add("mss")
        if first.flags & 0x02 and first.wscale is not None and second.wscale is None:
            changes.add("wscale_removed")
        if first.dscp is not None and second.dscp is not None and first.dscp != second.dscp:
            changes.add("dscp")
        if first.seq is not None and second.seq is not None and first.seq != second.seq:
            changes.add("seq_rewritten")
    hop = statistics.median(hops) if hops else None
    return sorted(changes), (int(hop) if hop is not None else None), nat


def _client_flow(directed: List[tuple], by_flow: Dict[tuple, List[Pkt]]) -> tuple:
    """The direction that opened the conversation (SYN without ACK), else the first seen."""
    for flow in directed:
        if any(p.flags & 0x12 == 0x02 for p in by_flow[flow]):
            return flow
    return min(directed, key=lambda flow: by_flow[flow][0].t)


def compare_points(tshark_path: str, path_a: str, path_b: str, name_a: str, name_b: str) -> TwoPointResult:
    a = read_packets(tshark_path, path_a)
    b = read_packets(tshark_path, path_b)
    result = compare_packets(a.packets, b.packets, name_a, name_b, cut=a.cut or b.cut)
    result.point_a.unreadable_frames = a.unreadable_frames
    result.point_b.unreadable_frames = b.unreadable_frames
    return result


def compare_packets(a: List[Pkt], b: List[Pkt], name_a: str, name_b: str, cut: bool = False) -> TwoPointResult:
    def capture(name: str, pkts: List[Pkt]) -> TwoPointCapture:
        return TwoPointCapture(name=name, packets=len(pkts),
                               start_epoch=pkts[0].t if pkts else None, end_epoch=pkts[-1].t if pkts else None)

    # First pass with any time distance, to learn the clock offset; then again
    # within a window around it so repeated keys (retransmissions) pair up right.
    for key_fn in (_key_exact, _key_seq, _key_ipid):
        _match_pass(a, b, key_fn, None)
    offset, method, _ = _estimate_offset(a, b)
    if offset is not None:
        _clear(a, b)
        max_delay = config.TWO_POINTS_MAX_DELAY_S
        window = (offset - max_delay, offset + max_delay)
        for key_fn in (_key_exact, _key_seq, _key_ipid):
            _match_pass(a, b, key_fn, window)
        offset, method, medians = _estimate_offset(a, b)
    else:
        medians = {}
    matched = sum(1 for p in a if p.match is not None)

    result = TwoPointResult(
        point_a=capture(name_a, a), point_b=capture(name_b, b),
        matched_packets=matched, clock_offset_s=round(offset, 6) if offset is not None else None,
        offset_method=method, truncated=cut,
    )
    if offset is None or not a or not b:
        return result

    # Time both captures cover, on A's clock, minus a margin at each end.
    margin = config.TWO_POINTS_MARGIN_S
    lo_a = max(a[0].t, b[0].t - offset) + margin
    hi_a = min(a[-1].t, b[-1].t - offset) - margin
    result.overlap_s = round(max(0.0, hi_a - lo_a), 3)
    if hi_a <= lo_a:
        return result

    by_flow_a: Dict[tuple, List[Pkt]] = defaultdict(list)
    for p in a:
        by_flow_a[p.flow].append(p)
    by_flow_b: Dict[tuple, List[Pkt]] = defaultdict(list)
    for p in b:
        by_flow_b[p.flow].append(p)

    # A directed flow at A goes A->B when its packets show up later at B than the
    # offset says (positive one-way delay); its packets at B are the matched ones.
    flows: List[TwoPointFlow] = []
    seen_b_flows = set()
    convs: Dict[tuple, List[tuple]] = defaultdict(list)
    for flow, pkts in by_flow_a.items():
        convs[pkts[0].conv].append(flow)
    for conv, directed in convs.items():
        a_to_b = b_to_a = None
        changes: set = set()
        hops = nat = None
        any_match = False
        for flow in directed:
            pkts = by_flow_a[flow]
            matched_pkts = [p for p in pkts if p.match is not None]
            if not matched_pkts:
                continue
            any_match = True
            b_flow = b[matched_pkts[0].match].flow
            seen_b_flows.add(b_flow)
            forward = medians.get(flow, offset) >= offset
            if forward:
                a_to_b = _direction(pkts, b, lo_a, hi_a, offset)
                pairs = [(p, b[p.match]) for p in matched_pkts]
            else:
                # Seen first at B: count what B sent and A did not receive.
                b_pkts = by_flow_b[b_flow]
                lo_b, hi_b = lo_a + offset, hi_a + offset
                inside = [p for p in b_pkts if lo_b <= p.t <= hi_b]
                got = [p for p in inside if p.match is not None]
                delays = [(a[p.match].t - p.t + offset) * 1000 for p in got]
                b_to_a = TwoPointDirection(
                    sent=len(inside), received=len(got), lost=len(inside) - len(got),
                    delay_ms=round(statistics.median(delays), 3) if delays else None,
                )
                pairs = [(b[p.match], p) for p in matched_pkts]
            found, hop, nat_pair = _changes(pairs)
            changes.update(found)
            if forward and hop is not None:
                hops = hop
            if nat_pair and nat is None:
                nat = nat_pair[1] if forward else nat_pair[0]
        if not any_match:
            continue
        if not ((a_to_b and a_to_b.sent) or (b_to_a and b_to_a.sent)):
            continue  # matched only outside the time both captures cover
        lost = (a_to_b.lost if a_to_b else 0) + (b_to_a.lost if b_to_a else 0)
        flows.append(TwoPointFlow(
            label=_label(_client_flow(directed, by_flow_a)),
            a_to_b=a_to_b, b_to_a=b_to_a, lost=lost, hops=hops,
            changes=sorted(changes), translated=nat,
        ))
        # Mark every directed flow at B that pairs with this conversation.
        for flow in directed:
            for p in by_flow_a[flow]:
                if p.match is not None:
                    seen_b_flows.add(b[p.match].flow)

    flows.sort(key=lambda f: (-f.lost, f.label))
    result.flows = flows[: config.TWO_POINTS_MAX_FLOWS]
    result.lost_a_to_b = sum(f.a_to_b.lost for f in flows if f.a_to_b)
    result.lost_b_to_a = sum(f.b_to_a.lost for f in flows if f.b_to_a)
    delays = [f.a_to_b.delay_ms for f in flows if f.a_to_b and f.a_to_b.delay_ms is not None]
    delays += [f.b_to_a.delay_ms for f in flows if f.b_to_a and f.b_to_a.delay_ms is not None]
    result.delay_ms = round(statistics.median(delays), 3) if delays else None

    # Conversations seen at one point only, inside the shared window: blocked
    # (or routed elsewhere) between the points. Without NAT a matching 5-tuple
    # would have paired; with NAT these are a best guess.
    def only(by_flow, seen, lo, hi) -> List[TwoPointOnlyFlow]:
        rows: Dict[tuple, TwoPointOnlyFlow] = {}
        for flow, pkts in by_flow.items():
            if flow in seen or any(p.match is not None for p in pkts):
                continue
            inside = [p for p in pkts if lo <= p.t <= hi]
            if not inside:
                continue
            conv = pkts[0].conv
            syn_only = all(p.flags & 0x02 and not p.flags & 0x10 for p in inside) if pkts[0].proto == 6 else False
            row = rows.get(conv)
            if row is None:
                rows[conv] = TwoPointOnlyFlow(label=_label(flow), packets=len(inside), syn_only=syn_only)
            else:
                row.packets += len(inside)
                row.syn_only = row.syn_only and syn_only
        return sorted(rows.values(), key=lambda r: (-r.packets, r.label))[: config.TWO_POINTS_MAX_FLOWS]

    matched_a_flows = {p.flow for p in a if p.match is not None}
    result.only_a = only(by_flow_a, matched_a_flows, lo_a, hi_a)
    result.only_b = only(by_flow_b, seen_b_flows, lo_a + offset, hi_a + offset)
    return result
