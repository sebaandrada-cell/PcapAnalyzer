"""What the capture shows to be fine, and what it cannot tell.

A technician needs to know where *not* to look. A check is only ruled out when
the capture holds enough traffic of that kind and no finding of any severity
talks about it; without that traffic it is listed as "not in the capture",
which is not the same as healthy.
"""
from __future__ import annotations

from statistics import median
from typing import Iterable, List, Optional, Tuple

from .. import config
from ..models import CaptureQuality, Issue, ResponseTimes, RuledOutCheck

# Findings that keep a check from being ruled out.
_RELATED = {
    "loss": ("tcp_retransmissions", "tcp_lost_segments", "tcp_dup_acks", "tcp_out_of_order", "tcp_no_sack",
             "pmtud_blackhole", "periodic_outage", "rtp_quality", "ping_loss", "microburst_loss"),
    "blocked": ("tcp_syn_rst", "tcp_syn_unanswered", "tcp_synack_rst", "tcp_idle_cut", "quic_blocked",
                "saas_media_blocked", "icmp_unreachable"),
    "latency": ("tcp_slow_handshake",),
    "server": ("tcp_slow_response", "http_slow", "http_server_errors", "tcp_delayed_ack_stalls"),
    "receiver": ("tcp_zero_window", "tcp_window_full", "tcp_no_window_scaling"),
    "mtu": ("pmtud_blackhole", "mss_low", "mss_not_clamped", "icmp_frag_needed", "ip_fragmentation_high",
            "ip_fragments_incomplete", "ip_fragment_overlap", "ipsec_outer_fragmentation",
            "df_exceeds_tunnel_mtu", "tunnel_mtu_inferred"),
    "dns": ("dns_unanswered", "dns_slow", "dns_servfail", "dns_nxdomain"),
    "tls": ("tls_alert", "tls_handshake_failure", "tls_suspicious_certificate", "tls_legacy_version"),
    "dhcp": ("dhcp_nak", "dhcp_declined", "dhcp_no_response", "dhcp_rogue_server"),
    "addresses": ("ip_duplicate", "arp_spoofing", "arp_storm"),
}
# These need to see both sides of the conversations to mean anything.
_NEEDS_BOTH_SIDES = ("loss", "blocked", "latency", "server", "receiver", "mtu")


def _ms(values: List[float]) -> Optional[float]:
    return round(median(values) * 1000, 1) if values else None


def _measure(state, times: ResponseTimes) -> Iterable[Tuple[str, int, int, Optional[float], bool]]:
    """(check, amount seen, amount needed, value to show, looks fine)."""
    tcp = list(state.tcp_convs.values())
    opened = [c for c in tcp if c.syn_ts is not None]
    completed = sum(1 for c in opened if c.synack_seen)
    rtts = [c.initial_rtt for c in opened if c.initial_rtt is not None]
    packets = sum(c.packets for c in tcp)
    lost = sum(c.retransmissions for c in tcp)
    pct = 100.0 * lost / packets if packets else 0.0
    answers = sum(s.responses for s in times.services)
    slowest = max((s.p95_ms for s in times.services), default=None)
    big = [c for c in tcp if c.payload_bytes >= config.RULED_OUT_MTU_BYTES]
    sessions = len(state.tls_sessions)
    dns = [e.latency_s for e in state.dns_answered]
    rtt = _ms(rtts)

    yield "loss", packets, config.RULED_OUT_MIN_PACKETS, round(pct, 2), pct <= config.RULED_OUT_LOSS_PCT
    yield "blocked", len(opened), 1, None, completed == len(opened)
    yield "latency", len(rtts), 1, rtt, rtt is not None and rtt < config.NETAPP_NET_SLOW_MS
    yield ("server", answers, config.RULED_OUT_MIN_ANSWERS, slowest,
           slowest is not None and slowest < config.TURN_SLOW_S * 1000)
    yield ("receiver", packets, config.RULED_OUT_MIN_PACKETS, None,
           not any(c.zero_window_events for c in tcp))
    yield "mtu", len(big), 1, None, not any(c.full_size_retrans for c in big)
    yield "dns", len(dns), 1, _ms(dns), True
    yield "tls", sessions, 1, None, True
    yield "dhcp", len(state.dhcp_servers), 1, None, True
    yield "addresses", len(state.arp_map), 2, None, True


def build(state, issues: List[Issue], times: ResponseTimes, quality: CaptureQuality) -> List[RuledOutCheck]:
    found = {issue.type for issue in issues}
    one_way = quality.one_way_conversations > 0
    checks: List[RuledOutCheck] = []
    for code, seen, needed, value, fine in _measure(state, times):
        if not found.isdisjoint(_RELATED[code]):
            continue
        if seen < needed:
            checks.append(RuledOutCheck(code=code, status="no_data", seen=seen))
        elif one_way and code in _NEEDS_BOTH_SIDES:
            checks.append(RuledOutCheck(code=code, status="one_way", seen=seen))
        elif fine:
            checks.append(RuledOutCheck(code=code, status="ok", seen=seen, value=value))
        # Neither a finding nor clearly fine: saying nothing is the honest answer.
    order = {"ok": 0, "one_way": 1, "no_data": 2}
    return sorted(checks, key=lambda c: order[c.status])
