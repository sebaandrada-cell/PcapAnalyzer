"""Issue detectors.

One module per detection pattern (see CLAUDE.md). Every module implements the
same interface: a ``detect(state: CaptureState) -> List[Issue]`` function.
"""
from __future__ import annotations

from typing import List

from ..models import Issue
from . import (
    arp_spoofing,
    cleartext_credentials,
    disguised_downloads,
    insecure_protocols,
    ip_fragment_overlap,
    port_scan,
    radius_problems,
    rogue_dhcp_ra,
    rtp_one_way,
    rtp_quality,
    sip_problems,
    wifi_airtime,
    wifi_disconnects,
    wifi_handshake,
    wifi_radio,
    wifi_roaming,
    arp_storm,
    dhcp_problems,
    dns_errors,
    dns_problems,
    duplicate_ip,
    eap_problems,
    fhrp_failover,
    http_errors,
    icmp_ttl_exceeded,
    icmp_unreachable,
    ip_fragmentation,
    ipsec_fragmentation,
    mss_clamping,
    mtu_mss,
    ospf_changes,
    routing_loop,
    stp_topology_change,
    tcp_dup_acks,
    tcp_handshake,
    tcp_lost_segments,
    tcp_out_of_order,
    tcp_resets,
    tcp_retransmissions,
    tcp_syn_rst,
    tcp_syn_unanswered,
    tcp_synack_rst,
    tcp_window_full,
    tcp_zero_window,
    tls_alerts,
    tls_certificates,
    tls_legacy,
    tunnel_df,
    tunnel_mtu,
    vpn_tunnels,
    windows_auth,
)

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

DETECTORS = [
    tcp_syn_rst,
    tcp_syn_unanswered,
    tcp_synack_rst,
    tcp_retransmissions,
    duplicate_ip,
    arp_storm,
    vpn_tunnels,
    ip_fragmentation,
    ipsec_fragmentation,
    mtu_mss,
    tunnel_mtu,
    mss_clamping,
    tunnel_df,
    dns_problems,
    dns_errors,
    tcp_handshake,
    tcp_zero_window,
    tls_alerts,
    tcp_dup_acks,
    tcp_lost_segments,
    tcp_out_of_order,
    tcp_window_full,
    tcp_resets,
    icmp_unreachable,
    icmp_ttl_exceeded,
    routing_loop,
    stp_topology_change,
    fhrp_failover,
    ospf_changes,
    http_errors,
    dhcp_problems,
    rogue_dhcp_ra,
    radius_problems,
    eap_problems,
    windows_auth,
    sip_problems,
    rtp_one_way,
    rtp_quality,
    wifi_radio,
    wifi_airtime,
    wifi_disconnects,
    wifi_handshake,
    wifi_roaming,
    tls_legacy,
    tls_certificates,
    port_scan,
    cleartext_credentials,
    disguised_downloads,
    insecure_protocols,
    arp_spoofing,
    ip_fragment_overlap,
]


def build_issues(state) -> List[Issue]:
    issues: List[Issue] = []
    for detector in DETECTORS:
        issues.extend(detector.detect(state))
    issues.sort(key=lambda issue: _SEVERITY_ORDER[issue.severity])
    return issues
