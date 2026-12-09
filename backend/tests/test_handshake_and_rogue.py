"""SYN never answered, client resetting the SYN-ACK, packets the capture
dropped, and rogue DHCP servers / IPv6 routers.

Unit tests on synthetic CaptureState, plus one synthetic capture run through
tshark to check the fields the engine reads."""
from __future__ import annotations

import ipaddress
import struct

import pytest

from app.analysis.engine import (
    CaptureState,
    ConvState,
    DhcpServerState,
    RouterAdvState,
    analyze_pcap,
)
from app.analysis.quality import apply_quality_caveats, build_capture_quality
from app.detectors import rogue_dhcp_ra, tcp_lost_segments, tcp_resets, tcp_syn_unanswered, tcp_synack_rst
from app.tshark import find_tshark
from tests.pcap_builder import ACK, MAC_A, MAC_B, MAC_BCAST, RST, SYN, _checksum, dhcp, tcp, udp, write_pcap


def _conv(stream_id=0, **kwargs) -> ConvState:
    base = dict(stream_id=stream_id, src="10.0.0.1", src_port=40000 + stream_id,
                dst="10.0.0.9", dst_port=3389)
    base.update(kwargs)
    return ConvState(**base)


def _state(**kwargs) -> CaptureState:
    state = CaptureState(first_ts=0.0, last_ts=20.0)
    for key, value in kwargs.items():
        setattr(state, key, value)
    return state


class TestSynUnanswered:
    def test_retried_syn_with_no_answer(self):
        conv = _conv(syn_ts=1.0, syn_count=3, packets=3)
        issues = tcp_syn_unanswered.detect(_state(tcp_convs={0: conv}))
        assert len(issues) == 1
        assert issues[0].type == "tcp_syn_unanswered"
        assert issues[0].evidence["syns"] == 3
        assert issues[0].evidence["stream_ids"] == [0]

    def test_single_syn_counts_when_the_capture_went_on(self):
        conv = _conv(syn_ts=1.0, syn_count=1)
        assert len(tcp_syn_unanswered.detect(_state(tcp_convs={0: conv}))) == 1

    def test_single_syn_at_the_end_of_the_capture_is_ignored(self):
        conv = _conv(syn_ts=19.5, syn_count=1)
        assert tcp_syn_unanswered.detect(_state(tcp_convs={0: conv})) == []

    def test_answered_or_refused_syn_is_not_reported(self):
        answered = _conv(0, syn_ts=1.0, syn_count=2, synack_seen=True)
        refused = _conv(1, syn_ts=1.0, syn_count=2, rst_ts=1.001)
        state = _state(tcp_convs={0: answered, 1: refused})
        assert tcp_syn_unanswered.detect(state) == []

    def test_attempts_to_the_same_port_are_one_finding(self):
        convs = {i: _conv(i, src="10.0.0.%d" % (i + 1), syn_ts=1.0, syn_count=2) for i in range(3)}
        issues = tcp_syn_unanswered.detect(_state(tcp_convs=convs))
        assert len(issues) == 1
        assert issues[0].evidence["attempts"] == 3
        assert issues[0].evidence["syns"] == 6

    def test_port_scanner_is_left_to_the_scan_detector(self):
        state = _state(tcp_convs={0: _conv(syn_ts=1.0, syn_count=2)})
        state.security.syn_probes["10.0.0.1"] = {("10.0.0.9", port): False for port in range(1, 40)}
        assert tcp_syn_unanswered.detect(state) == []

    def test_one_way_capture_lowers_it_to_info(self):
        issues = tcp_syn_unanswered.detect(_state(tcp_convs={0: _conv(syn_ts=1.0, syn_count=2)}))
        quality = build_capture_quality(_state())
        quality.notes.append(quality.notes[0] if quality.notes else _one_way_note())
        lowered = apply_quality_caveats(issues, quality)
        assert lowered[0].severity == "info"


def _one_way_note():
    from app.models import QualityNote
    return QualityNote(code="one_way", severity="warning", title="", detail="",
                       title_en="", detail_en="")


class TestSynAckReset:
    def _reset(self, stream_id=0, rst_after=0.0005, **kwargs):
        return _conv(stream_id, syn_ts=1.0, synack_ts=1.012, synack_seen=True,
                     rst_ts=1.012 + rst_after, client_rst_ts=1.012 + rst_after,
                     resets_midstream=1, **kwargs)

    def test_client_reset_after_synack(self):
        issues = tcp_synack_rst.detect(_state(tcp_convs={0: self._reset()}))
        assert len(issues) == 1
        assert issues[0].type == "tcp_synack_rst"
        assert issues[0].evidence["min_syn_to_synack_ms"] == pytest.approx(12.0)
        assert "tiempo de espera" in issues[0].detail

    def test_late_client_reset_is_left_to_tcp_resets(self, monkeypatch):
        monkeypatch.setattr("app.config.TCP_RESET_MIN_CONVS", 1)
        conv = self._reset(rst_after=5.0)
        state = _state(tcp_convs={0: conv})
        assert tcp_synack_rst.detect(state) == []
        assert len(tcp_resets.detect(state)) == 1

    def test_reported_reset_is_not_counted_again_as_midstream(self, monkeypatch):
        monkeypatch.setattr("app.config.TCP_RESET_MIN_CONVS", 1)
        assert tcp_resets.detect(_state(tcp_convs={0: self._reset()})) == []

    def test_half_open_scan_is_ignored(self):
        state = _state(tcp_convs={0: self._reset()})
        state.security.syn_probes["10.0.0.1"] = {("10.0.0.9", port): False for port in range(1, 40)}
        assert tcp_synack_rst.detect(state) == []


class TestCaptureDrops:
    def test_acked_unseen_gives_a_quality_note(self):
        conv = _conv(packets=40, syn_ts=0.1, synack_seen=True, ack_seen=True,
                     bytes_fwd=4000, bytes_rev=4000, acked_unseen=3)
        quality = build_capture_quality(_state(tcp_convs={0: conv}, packets=40))
        notes = {note.code: note for note in quality.notes}
        assert notes["capture_drops"].severity == "info"
        assert quality.capture_drop_events == 3

    def test_many_drops_are_a_warning(self):
        conv = _conv(packets=400, bytes_fwd=4000, bytes_rev=4000, ack_seen=True, acked_unseen=12)
        quality = build_capture_quality(_state(tcp_convs={0: conv}, packets=400))
        assert {n.code: n.severity for n in quality.notes}["capture_drops"] == "warning"

    def test_lost_segments_the_peer_acked_are_capture_loss(self, monkeypatch):
        monkeypatch.setattr("app.config.TCP_LOST_SEGMENT_MIN", 1)
        conv = _conv(lost_segments=2, acked_unseen=2, retransmissions=4)
        issue = tcp_lost_segments.detect(_state(tcp_convs={0: conv}))[0]
        assert issue.severity == "info"
        assert issue.evidence["confirmed_loss"] is False
        assert "captura" in issue.detail


class TestRogueDhcpAndRa:
    def test_one_dhcp_server_is_fine(self):
        state = _state(dhcp_servers={"10.0.0.1": DhcpServerState(offers=3)})
        assert rogue_dhcp_ra.detect(state) == []

    def test_two_dhcp_servers(self):
        state = _state(dhcp_servers={
            "10.0.0.1": DhcpServerState(offers=5, macs={"02:00:00:00:00:01"}, first_ts=1.0),
            "192.168.1.1": DhcpServerState(offers=2, macs={"02:00:00:00:00:99"}, first_ts=2.0),
        })
        issues = rogue_dhcp_ra.detect(state)
        assert [i.type for i in issues] == ["dhcp_rogue_server"]
        assert "192.168.1.1" in issues[0].detail
        assert "02:00:00:00:00:99" in issues[0].detail

    def test_two_default_routers_is_a_warning(self):
        state = _state(ipv6_routers={
            "fe80::1": RouterAdvState(count=3, default_router=True),
            "fe80::2": RouterAdvState(count=1, default_router=True),
        })
        issue = rogue_dhcp_ra.detect(state)[0]
        assert issue.type == "ipv6_rogue_ra"
        assert issue.severity == "warning"

    def test_second_router_that_is_not_a_gateway_is_info(self):
        state = _state(ipv6_routers={
            "fe80::1": RouterAdvState(count=3, default_router=True),
            "fe80::2": RouterAdvState(count=1, default_router=False),
        })
        assert rogue_dhcp_ra.detect(state)[0].severity == "info"


# ---- end to end through tshark ------------------------------------------------
MAC_ROGUE = bytes.fromhex("020000000099")


def _eth(dst: bytes, src: bytes, payload: bytes, ethertype: bytes = b"\x08\x00") -> bytes:
    return dst + src + ethertype + payload


def _router_advert(src: str, lifetime: int) -> bytes:
    dst = "ff02::1"
    body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, lifetime, 0, 0)
    pseudo = (ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
              + struct.pack("!I3xB", len(body), 58))
    body = body[:2] + struct.pack("!H", _checksum(pseudo + body)) + body[4:]
    header = struct.pack("!IHBB", 0x60000000, len(body), 58, 255)
    header += ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
    return _eth(b"\x33\x33\x00\x00\x00\x01", MAC_A if src.endswith("1") else MAC_ROGUE,
                header + body, b"\x86\xdd")


def _packets():
    c, blocked, srv = "10.0.0.1", "10.0.0.9", "10.0.0.2"
    up = lambda pkt: _eth(MAC_B, MAC_A, pkt)
    down = lambda pkt: _eth(MAC_A, MAC_B, pkt)
    p = []
    # Unanswered SYN, retried twice
    for t in (0.0, 1.0, 3.0):
        p.append((t, up(tcp(c, blocked, 40000, 3389, 1000, 0, SYN))))
    # Client resets the SYN-ACK 0.4 ms after it arrives
    p.append((4.000, up(tcp(c, srv, 40001, 8443, 2000, 0, SYN))))
    p.append((4.030, down(tcp(srv, c, 8443, 40001, 9000, 2001, SYN | ACK))))
    p.append((4.0304, up(tcp(c, srv, 40001, 8443, 2001, 0, RST))))
    # The capture misses a segment the server then acknowledges
    p.append((5.000, up(tcp(c, srv, 40002, 80, 100, 0, SYN))))
    p.append((5.010, down(tcp(srv, c, 80, 40002, 500, 101, SYN | ACK))))
    p.append((5.020, up(tcp(c, srv, 40002, 80, 101, 501, ACK))))
    p.append((5.030, up(tcp(c, srv, 40002, 80, 101, 501, ACK, payload=b"a" * 100))))
    # segment 201..300 never captured
    p.append((5.050, down(tcp(srv, c, 80, 40002, 501, 301, ACK))))
    # Two DHCP servers answer
    for server, mac, xid in (("10.0.0.254", MAC_B, 0x11), ("192.168.1.1", MAC_ROGUE, 0x22)):
        client_mac = bytes.fromhex("0200000000%02x" % xid)
        p.append((6.0 + xid / 100, _eth(MAC_BCAST, client_mac,
                  udp("0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, xid, client_mac)))))
        p.append((6.1 + xid / 100, _eth(client_mac, mac,
                  udp(server, "255.255.255.255", 67, 68,
                      dhcp(2, xid, client_mac, "10.0.0.50", server, reply=True)))))
    # Two IPv6 routers advertise themselves as default gateway
    p.append((8.0, _router_advert("fe80::1", 1800)))
    p.append((9.0, _router_advert("fe80::99", 1800)))
    p.append((12.0, up(udp(c, "10.0.0.53", 5353, 53, b"\x00" * 12))))
    return p


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    path = tmp_path_factory.mktemp("handshake") / "handshake.pcap"
    write_pcap(str(path), _packets())
    return analyze_pcap(find_tshark(), str(path), "handshake.pcap", path.stat().st_size)


def _by_type(result, kind):
    return [issue for issue in result.issues if issue.type == kind]


def test_e2e_unanswered_syn(result):
    issue = _by_type(result, "tcp_syn_unanswered")[0]
    assert issue.evidence["dst"] == "10.0.0.9"
    assert issue.evidence["syns"] == 3


def test_e2e_client_resets_synack(result):
    issue = _by_type(result, "tcp_synack_rst")[0]
    assert issue.evidence["dst_port"] == 8443
    assert issue.evidence["min_syn_to_synack_ms"] == pytest.approx(30.0, abs=0.5)
    assert _by_type(result, "tcp_resets") == []


def test_e2e_capture_drops(result):
    assert result.capture_quality.capture_drop_events >= 1
    assert "capture_drops" in {note.code for note in result.capture_quality.notes}


def test_e2e_rogue_dhcp_and_ra(result):
    dhcp_issue = _by_type(result, "dhcp_rogue_server")[0]
    assert {s["server"] for s in dhcp_issue.evidence["servers"]} == {"10.0.0.254", "192.168.1.1"}
    ra_issue = _by_type(result, "ipv6_rogue_ra")[0]
    assert {r["router"] for r in ra_issue.evidence["routers"]} == {"fe80::1", "fe80::99"}
    assert ra_issue.severity == "warning"
