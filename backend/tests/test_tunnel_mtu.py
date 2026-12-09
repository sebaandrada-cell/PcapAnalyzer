"""MTU phase 2: tunnel MTU inferred from the capture, TCP inside a tunnel
whose MSS was not clamped, and DF packets of the tunnel that do not fit the
path. Synthetic captures through real tshark."""
from __future__ import annotations

import struct

import pytest

from app.analysis import analyze_pcap
from app.tshark import find_tshark
from tests.pcap_builder import (ACK, MAC_A, MAC_B, SYN, esp_fragments, icmp_frag_needed,
                                ipv4, mss_option, tcp, write_pcap)

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

GW_A, GW_B = "203.0.113.1", "198.51.100.1"
ROUTER = "192.0.2.254"
HOST_A, HOST_B = "10.1.0.10", "10.2.0.20"


def _frame(ip_packet: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + ip_packet


def _analyze(tmp_path, ip_packets):
    pcap = tmp_path / "t.pcap"
    write_pcap(str(pcap), [(1.0 + i * 0.01, _frame(p)) for i, p in enumerate(ip_packets)])
    return analyze_pcap(tshark_path=find_tshark(), pcap_path=str(pcap),
                        original_filename="t.pcap", size_bytes=pcap.stat().st_size)


def _issues(result, kind):
    return [i for i in result.issues if i.type == kind]


def gre(src: str, dst: str, inner: bytes) -> bytes:
    return ipv4(src, dst, 47, struct.pack("!HH", 0, 0x0800) + inner)


def esp_sized(src: str, dst: str, total_len: int, seq: int, df: bool = True) -> bytes:
    payload = struct.pack("!II", 0x1001, seq) + b"\xaa" * (total_len - 28)
    return ipv4(src, dst, 50, payload, ip_id=seq, flags_frag=0x4000 if df else 0)


def natt_sized(src: str, dst: str, total_len: int, seq: int) -> bytes:
    data = struct.pack("!II", 0x2002, seq) + b"\xbb" * (total_len - 36)
    udp_packet = struct.pack("!HHHH", 4500, 4500, 8 + len(data), 0) + data
    return ipv4(src, dst, 17, udp_packet, ip_id=seq)


def _gre_handshake(mss_client: int, mss_server: int, sport: int = 40000):
    syn = tcp(HOST_A, HOST_B, sport, 443, 1, 0, SYN, options=mss_option(mss_client))
    synack = tcp(HOST_B, HOST_A, 443, sport, 1000, 2, SYN | ACK,
                 options=mss_option(mss_server))
    return [gre(GW_A, GW_B, syn), gre(GW_B, GW_A, synack)]


# --- mss_not_clamped -----------------------------------------------------------

@needs_tshark
def test_tcp_inside_gre_keeps_the_inner_endpoints(tmp_path):
    result = _analyze(tmp_path, _gre_handshake(1460, 1460))
    conv = result.conversations.tcp[0]
    assert {conv.src, conv.dst} == {HOST_A, HOST_B}


@needs_tshark
def test_unclamped_mss_in_gre_without_evidence_is_info(tmp_path):
    found = _issues(_analyze(tmp_path, _gre_handshake(1460, 1460)), "mss_not_clamped")
    assert len(found) == 1
    issue = found[0]
    assert issue.severity == "info"
    ev = issue.evidence
    assert ev["tunnel_type"] == "gre"
    assert ev["overhead"] == 24 and ev["overhead_measured"] is True
    assert ev["path_mtu"] == 1500 and ev["path_mtu_source"] == "assumed"
    assert ev["tunnel_mtu"] == 1476 and ev["recommended_mss"] == 1436
    assert ev["max_mss"] == 1460 and ev["conversations"] == 1
    assert HOST_A in ev["examples"][0]


@needs_tshark
def test_clamped_mss_in_gre_is_not_reported(tmp_path):
    result = _analyze(tmp_path, _gre_handshake(1436, 1460))
    assert _issues(result, "mss_not_clamped") == []


@needs_tshark
def test_unclamped_mss_with_icmp_about_the_tunnel_is_a_warning(tmp_path):
    packets = _gre_handshake(1400, 1460) + [
        icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_proto=47)]
    result = _analyze(tmp_path, packets)
    found = _issues(result, "mss_not_clamped")
    assert [i.severity for i in found] == ["warning"]
    assert found[0].evidence["path_mtu_source"] == "icmp"
    assert found[0].evidence["recommended_mss"] == 1400 - 24 - 40
    inferred = _issues(result, "tunnel_mtu_inferred")
    assert len(inferred) == 1
    assert inferred[0].evidence["tunnel_mtu"] == 1376


@needs_tshark
def test_plain_tcp_outside_a_tunnel_is_not_checked(tmp_path):
    packets = [tcp(HOST_A, HOST_B, 40000, 443, 1, 0, SYN, options=mss_option(1460)),
               icmp_frag_needed(ROUTER, HOST_A, 1400, HOST_A, HOST_B)]
    assert _issues(_analyze(tmp_path, packets), "mss_not_clamped") == []


# --- tunnel_mtu_inferred ---------------------------------------------------------

@needs_tshark
def test_esp_tunnel_mtu_from_icmp(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1400, 1),
               icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_proto=50)]
    found = _issues(_analyze(tmp_path, packets), "tunnel_mtu_inferred")
    assert len(found) == 1
    ev = found[0].evidence
    assert ev["tunnel_type"] == "esp" and ev["nat_t"] is False
    assert ev["path_mtu"] == 1400 and ev["path_mtu_source"] == "icmp"
    assert ev["overhead"] == 73 and ev["overhead_measured"] is False
    assert ev["tunnel_mtu"] == 1327 and ev["recommended_mss"] == 1287
    assert found[0].severity == "info"
    assert "1327" in found[0].title and "1327" in found[0].title_en


@needs_tshark
def test_esp_tunnel_mtu_from_fragmentation(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1000, 1)]
    packets += esp_fragments(GW_A, GW_B, 0x1001, 2, size=1600, ip_id=100)
    found = _issues(_analyze(tmp_path, packets), "tunnel_mtu_inferred")
    assert len(found) == 1
    assert found[0].evidence["path_mtu_source"] == "fragmentation"
    assert found[0].evidence["path_mtu"] == 1500
    assert found[0].evidence["tunnel_mtu"] == 1500 - 73


@needs_tshark
def test_nat_t_adds_the_udp_header_to_the_overhead(tmp_path):
    packets = [natt_sized(GW_A, GW_B, 1300, 1),
               icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_dport=4500)]
    found = _issues(_analyze(tmp_path, packets), "tunnel_mtu_inferred")
    assert len(found) == 1
    assert found[0].evidence["nat_t"] is True
    assert found[0].evidence["overhead"] == 81
    assert found[0].evidence["tunnel_mtu"] == 1400 - 81


@needs_tshark
def test_no_evidence_no_inferred_mtu(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1400, n) for n in range(1, 4)]
    packets += [esp_sized(GW_B, GW_A, 1400, n) for n in range(1, 4)]
    result = _analyze(tmp_path, packets)
    for kind in ("tunnel_mtu_inferred", "df_exceeds_tunnel_mtu", "mss_not_clamped"):
        assert _issues(result, kind) == []


@needs_tshark
def test_icmp_quoting_esp_is_not_a_tunnel_of_the_router(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1400, 1)]
    packets += [icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_proto=50)] * 3
    result = _analyze(tmp_path, packets)
    assert [(t.peer_a, t.peer_b) for t in result.tunnels] == [(GW_A, GW_B)]


# --- df_exceeds_tunnel_mtu ---------------------------------------------------------

@needs_tshark
def test_df_packets_keep_coming_after_the_icmp(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1500, 1),
               icmp_frag_needed(ROUTER, GW_A, 1492, GW_A, GW_B, orig_proto=50),
               esp_sized(GW_A, GW_B, 1500, 2)]
    found = _issues(_analyze(tmp_path, packets), "df_exceeds_tunnel_mtu")
    assert len(found) == 1
    ev = found[0].evidence
    assert found[0].severity == "warning"
    assert ev["packets"] == 2 and ev["largest_packet"] == 1500
    assert ev["after_icmp"] is True and ev["path_mtu"] == 1492
    assert ev["tunnel_mtu"] == 1492 - 73


@needs_tshark
def test_one_df_packet_before_the_icmp_is_info(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1500, 1),
               icmp_frag_needed(ROUTER, GW_A, 1492, GW_A, GW_B, orig_proto=50),
               esp_sized(GW_A, GW_B, 1400, 2)]
    found = _issues(_analyze(tmp_path, packets), "df_exceeds_tunnel_mtu")
    assert [i.severity for i in found] == ["info"]
    assert found[0].evidence["after_icmp"] is False


@needs_tshark
def test_packets_without_df_are_not_reported(tmp_path):
    packets = [esp_sized(GW_A, GW_B, 1500, n, df=False) for n in range(1, 5)]
    packets.append(icmp_frag_needed(ROUTER, GW_A, 1492, GW_A, GW_B, orig_proto=50))
    assert _issues(_analyze(tmp_path, packets), "df_exceeds_tunnel_mtu") == []


@needs_tshark
def test_packets_that_fit_are_not_reported(tmp_path):
    packets = [icmp_frag_needed(ROUTER, GW_A, 1400, GW_A, GW_B, orig_proto=50)]
    packets += [esp_sized(GW_A, GW_B, 1400, n) for n in range(1, 5)]
    assert _issues(_analyze(tmp_path, packets), "df_exceeds_tunnel_mtu") == []


def test_icmp_about_the_tunnel_explains_retransmissions_inside_it(tmp_path):
    from app.analysis.engine import ConvState, IcmpFragEvent
    from app.detectors import mtu_mss
    from tests.test_detectors import _state
    conv = ConvState(0, HOST_A, 40000, HOST_B, 443, mss_client=1460, mss_server=1460,
                     full_size_retrans=3, tunnel=("gre", tuple(sorted((GW_A, GW_B)))))
    event = IcmpFragEvent(ts=1.0, src=ROUTER, dst=GW_A, mtu=1400,
                          quoted_src=GW_A, quoted_dst=GW_B, quoted_proto=47)
    issues = mtu_mss.detect(_state(tcp_convs={0: conv}, icmp_frag_events=[event]))
    assert "pmtud_blackhole" not in [i.type for i in issues]
