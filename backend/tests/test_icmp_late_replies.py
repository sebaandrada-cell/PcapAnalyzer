"""A Mac on a home network answered late DNS and QUIC replies with ICMP port
unreachable (its socket was already closed). That is not a service down."""
from __future__ import annotations

import pytest

from app.analysis import analyze_pcap
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, icmp_error, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

HOST, DNS, WEB, SERVER = "192.168.200.169", "192.168.200.200", "173.194.76.95", "10.0.0.9"


def _frame(ip_packet: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + ip_packet


def _analyze(tmp_path, packets):
    pcap = tmp_path / "t.pcap"
    write_pcap(str(pcap), [(1.0 + i, _frame(p)) for i, p in enumerate(packets)])
    result = analyze_pcap(tshark_path=find_tshark(), pcap_path=str(pcap),
                          original_filename="t.pcap", size_bytes=pcap.stat().st_size)
    return [i for i in result.issues if i.type == "icmp_unreachable"]


@needs_tshark
def test_late_dns_and_quic_replies_are_info(tmp_path):
    issues = _analyze(tmp_path, [
        # the host rejects a DNS answer (53 -> 54321) and a QUIC packet (443 -> 61000)
        icmp_error(HOST, DNS, 3, 3, DNS, HOST, orig_ports=(53, 54321)),
        icmp_error(HOST, WEB, 3, 3, WEB, HOST, orig_ports=(443, 61000)),
    ])
    assert len(issues) == 1
    issue = issues[0]
    assert issue.severity == "info"
    assert issue.evidence["late_replies"] == 2
    assert "tarde" in issue.detail and "late" in issue.detail_en


@needs_tshark
def test_closed_service_port_is_still_a_warning(tmp_path):
    issues = _analyze(tmp_path, [
        # a client sent to UDP 9999 on the server and nothing listens there
        icmp_error(SERVER, HOST, 3, 3, HOST, SERVER, orig_ports=(40000, 9999)),
        icmp_error(HOST, DNS, 3, 3, DNS, HOST, orig_ports=(53, 54321)),
    ])
    by_reporter = {i.evidence["reporter"]: i for i in issues}
    assert by_reporter[SERVER].severity == "warning"
    assert by_reporter[SERVER].evidence["late_replies"] == 0
    assert by_reporter[HOST].severity == "info"
