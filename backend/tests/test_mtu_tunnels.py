"""MTU problems around IPsec tunnels: the encrypted packet fragmented after
encryption, ICMP Fragmentation Needed about the tunnel itself, and the PMTUD
black-hole check matched to the flow the ICMP quotes."""
from __future__ import annotations

import struct

import pytest

from app.analysis import analyze_pcap
from app.analysis.engine import IcmpFragEvent
from app.detectors import mtu_mss
from app.tshark import find_tshark
from tests.pcap_builder import (MAC_A, MAC_B, esp, esp_fragments, icmp_frag_needed,
                                ip_fragments, udp_fragments, write_pcap)
from tests.test_detectors import _conv, _state

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

GW_A, GW_B = "203.0.113.1", "198.51.100.1"   # FortiGate and the remote gateway
ROUTER = "192.0.2.254"                       # hop with the smaller MTU


def _frame(ip_packet: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + ip_packet


def _analyze(tmp_path, ip_packets):
    pcap = tmp_path / "t.pcap"
    write_pcap(str(pcap), [(1.0 + i * 0.01, _frame(p)) for i, p in enumerate(ip_packets)])
    return analyze_pcap(tshark_path=find_tshark(), pcap_path=str(pcap),
                        original_filename="t.pcap", size_bytes=pcap.stat().st_size)


def _issues(result, kind):
    return [i for i in result.issues if i.type == kind]


def _natt_fragments(ip_id, drop_last=False):
    data = struct.pack("!II", 0x2002, 1) + b"\xbb" * 1600  # ESP inside UDP 4500
    udp_packet = struct.pack("!HHHH", 4500, 4500, 8 + len(data), 0) + data
    return ip_fragments(GW_A, GW_B, 17, udp_packet, ip_id, drop_last=drop_last)


@needs_tshark
def test_esp_fragmented_after_encryption_is_reported(tmp_path):
    packets = [esp(GW_A, GW_B, 0x1001, 1)]
    for n in range(3):
        packets += esp_fragments(GW_A, GW_B, 0x1001, n + 2, size=1600, ip_id=100 + n)
    found = _issues(_analyze(tmp_path, packets), "ipsec_outer_fragmentation")
    assert len(found) == 1
    issue = found[0]
    assert issue.severity == "warning"
    assert issue.evidence["datagrams"] == 3
    assert issue.evidence["incomplete"] == 0
    assert issue.evidence["largest_first_fragment"] == 1500
    assert {GW_A, GW_B} == {issue.evidence["gateway_a"], issue.evidence["gateway_b"]}


@needs_tshark
def test_a_single_complete_esp_fragmentation_is_info(tmp_path):
    packets = esp_fragments(GW_A, GW_B, 0x1001, 1, size=1600, ip_id=7)
    found = _issues(_analyze(tmp_path, packets), "ipsec_outer_fragmentation")
    assert [i.severity for i in found] == ["info"]


@needs_tshark
def test_lost_esp_fragment_is_a_warning(tmp_path):
    packets = esp_fragments(GW_A, GW_B, 0x1001, 1, size=1600, ip_id=7, drop_last=True)
    packets.append(esp(GW_A, GW_B, 0x1001, 2))  # the capture goes on afterwards
    found = _issues(_analyze(tmp_path, packets), "ipsec_outer_fragmentation")
    assert [i.severity for i in found] == ["warning"]
    assert found[0].evidence["incomplete"] == 1


@needs_tshark
def test_nat_t_udp_4500_fragmentation_counts_as_ipsec(tmp_path):
    found = _issues(_analyze(tmp_path, _natt_fragments(9)), "ipsec_outer_fragmentation")
    assert len(found) == 1
    assert found[0].evidence["encapsulation"] == "nat-t"


@needs_tshark
def test_plain_udp_fragmentation_is_not_ipsec(tmp_path):
    packets = udp_fragments("10.0.0.1", "10.0.0.2", 40000, 9999, 1600, ip_id=5)
    assert _issues(_analyze(tmp_path, packets), "ipsec_outer_fragmentation") == []


@needs_tshark
def test_icmp_frag_needed_about_esp_points_at_the_tunnel(tmp_path):
    packets = [esp(GW_A, GW_B, 0x1001, 1),
               icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_proto=50)]
    found = _issues(_analyze(tmp_path, packets), "icmp_frag_needed")
    assert len(found) == 1
    assert found[0].evidence["tunnel_outer"] is True
    assert "IPsec" in found[0].title and "IPsec" in found[0].title_en


@needs_tshark
def test_icmp_frag_needed_about_nat_t_points_at_the_tunnel(tmp_path):
    packets = [icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_dport=4500)]
    found = _issues(_analyze(tmp_path, packets), "icmp_frag_needed")
    assert found[0].evidence["tunnel_outer"] is True


@needs_tshark
def test_icmp_frag_needed_about_plain_traffic_stays_as_before(tmp_path):
    packets = [icmp_frag_needed(ROUTER, "10.0.0.1", 1400, "10.0.0.1", "10.0.0.2")]
    found = _issues(_analyze(tmp_path, packets), "icmp_frag_needed")
    assert found[0].evidence["tunnel_outer"] is False
    assert found[0].evidence["quoted_dst"] == "10.0.0.2"


# --- PMTUD black hole: only an ICMP about this flow explains the retransmissions

def _blackhole(events):
    conv = _conv(mss_client=1460, mss_server=1460, full_size_retrans=3)
    issues = mtu_mss.detect(_state(tcp_convs={0: conv}, icmp_frag_events=events))
    return "pmtud_blackhole" in [i.type for i in issues]


def test_icmp_about_another_flow_does_not_hide_a_black_hole():
    other = IcmpFragEvent(ts=1.0, src=ROUTER, dst="10.0.0.1", mtu=1400,
                          quoted_src="10.0.0.1", quoted_dst="10.9.9.9", quoted_proto=17)
    assert _blackhole([other])


def test_icmp_about_this_flow_explains_the_retransmissions():
    same = IcmpFragEvent(ts=1.0, src=ROUTER, dst="10.0.0.1", mtu=1400,
                         quoted_src="10.0.0.1", quoted_dst="10.0.0.2", quoted_proto=6)
    assert not _blackhole([same])


def test_icmp_about_the_tunnel_does_not_hide_an_inner_black_hole():
    # The gateway got the ICMP for the ESP packet; the TCP endpoints never did.
    tunnel = IcmpFragEvent(ts=1.0, src=ROUTER, dst="10.0.0.1", mtu=1400,
                           quoted_src="10.0.0.1", quoted_dst=GW_B, quoted_proto=50)
    assert _blackhole([tunnel])
