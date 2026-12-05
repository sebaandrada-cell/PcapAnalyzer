"""A real capture from a home network: Bonjour (mDNS) queries to 224.0.0.251
must not show up as unanswered or slow DNS."""
from __future__ import annotations

import pytest

from app.analysis import analyze_pcap
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, dns_query, dns_response, udp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")


def _frame(ip_packet: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + ip_packet


@needs_tshark
def test_mdns_is_not_reported_as_dns_problems(tmp_path):
    packets = [
        udp("192.168.1.10", "224.0.0.251", 5353, 5353, dns_query(0, "_spotify-connect._tcp.local")),
        udp("192.168.1.10", "224.0.0.251", 5353, 5353, dns_query(0, "_companion-link._tcp.local")),
        udp("192.168.1.20", "224.0.0.251", 5353, 5353,
            dns_response(0, "_companion-link._tcp.local")),
        # Real DNS in the same capture is still checked.
        udp("192.168.1.10", "192.168.1.1", 53000, 53, dns_query(7, "example.test")),
    ]
    times = [1.0, 1.1, 4.5, 2.0]
    pcap = tmp_path / "t.pcap"
    write_pcap(str(pcap), [(t, _frame(p)) for t, p in zip(times, packets)])
    result = analyze_pcap(tshark_path=find_tshark(), pcap_path=str(pcap),
                          original_filename="t.pcap", size_bytes=pcap.stat().st_size)
    dns_issues = [i for i in result.issues if i.type.startswith("dns_")]
    assert [i.evidence["query_name"] for i in dns_issues] == ["example.test"]
