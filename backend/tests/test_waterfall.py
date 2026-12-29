"""Where the time of each connection went (analysis/waterfall.py)."""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests import scenarios as s

TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")


@pytest.fixture
def waterfall(tmp_path):
    def run(packets):
        path = tmp_path / "waterfall.pcap"
        b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
        return analyze_pcap(TSHARK, str(path), "waterfall.pcap", path.stat().st_size).waterfall
    return run


def lookup(at, latency, client_port=40000):
    resolver = "10.0.0.53"
    return [
        (at, s.eth(b.udp(s.C, resolver, client_port, 53, b.dns_query(7, "app.example.com")), True)),
        (at + latency, s.eth(b.udp(resolver, s.C, 53, client_port,
                                   b.dns_response(7, "app.example.com", s.S)), False)),
    ]


def test_every_phase_of_a_plain_connection(waterfall):
    conv = s.Conv(50000, 9000, s.T0 + 0.31, rtt=0.02)
    conv.up(b"q" * 200, 0.5)       # the client's own pause: no phase
    conv.down(b"r" * 900, 0.7)
    conv.down(b"r" * 900, 0.2)
    conv.up(b"q" * 200, 3)
    conv.down(b"r" * 900, 0.1)
    result = waterfall(lookup(s.T0, 0.3) + conv.packets)
    row = result.connections[0]
    assert result.total == 1 and row.outcome == "ok" and row.answers == 2
    assert row.name == "app.example.com" and row.tls_ms is None
    assert row.dns_ms == pytest.approx(300, abs=1)
    assert row.connect_ms == pytest.approx(20, abs=1)
    assert row.wait_ms == pytest.approx(800, abs=1)
    assert row.receive_ms == pytest.approx(200, abs=1)
    assert row.total_ms == pytest.approx(1320, abs=2)
    assert row.slowest_frame == 7


def test_one_lookup_is_charged_to_one_connection(waterfall):
    convs = [s.Conv(50000 + i, 9000, s.T0 + 0.31 + i * 0.01) for i in range(3)]
    rows = waterfall(lookup(s.T0, 0.3) + [p for c in convs for p in c.packets]).connections
    assert sorted(r.dns_ms or 0 for r in rows) == [0, 0, pytest.approx(300, abs=1)]


def test_an_old_lookup_is_not_charged(waterfall):
    conv = s.Conv(50000, 9000, s.T0 + 30)
    assert waterfall(lookup(s.T0, 0.3) + conv.packets).connections[0].dns_ms is None


def test_encrypted_connections_are_timed(waterfall):
    result = waterfall(s.slow_https_server())
    assert result.total == 6
    for row in result.connections:  # these conversations start without a handshake
        assert row.tls_ms is None and row.wait_ms == pytest.approx(3 * 2520, abs=20)


@pytest.mark.parametrize("tls13", [False, True])
def test_the_handshake_is_its_own_phase(waterfall, tls13):
    conv = s.Conv(50000, 443, s.T0)
    conv.up(b.tls_client_hello("app.example.com"), 0.01)
    if tls13:
        conv.down(s.tls_data(1200), 0.4)  # encrypted already: certificate and Finished
        conv.up(s.tls_data(53), 0.05)     # client Finished
        handshake = 450
    else:
        conv.down(b.tls_server_hello_certificate(b"\x30\x03\x02\x01\x05"), 0.4)
        handshake = 400
    conv.up(s.tls_data(300), 2)           # the client took its time to ask
    conv.down(s.tls_data(1400), 0.25)
    row = waterfall(conv.packets).connections[0]
    assert row.name == "app.example.com" and row.outcome == "ok"
    assert row.tls_ms == pytest.approx(handshake, abs=1)
    assert row.wait_ms == pytest.approx(250, abs=1)


def test_unfinished_connections_say_where_they_stopped(waterfall):
    refused = s.Conv(50001, 81, s.T0)
    refused.packets = refused.packets[:1]
    refused.t = s.T0
    refused.reset(False, 0.05)
    silent = [(s.T0 + t, s.eth(b.tcp(s.C, s.S, 50002, 82, 1, 0, b.SYN, 64000, b"", b""), True))
              for t in (0, 1, 3)]
    waiting = s.Conv(50003, 83, s.T0)
    waiting.up(b"q" * 200, 0.1)
    waiting.ack(False, 0.02)
    waiting.t += 8
    waiting._send(True, b.FIN | b.ACK)
    hello = s.Conv(50004, 443, s.T0)
    hello.up(b.tls_client_hello("app.example.com"), 0.01)
    hello.ack(False, 0.02)
    hello.reset(True, 5)
    rows = {r.port: r for r in waterfall(
        refused.packets + silent + waiting.packets + hello.packets).connections}
    assert {port: r.outcome for port, r in rows.items()} == {
        81: "refused", 82: "no_answer", 83: "unanswered", 443: "tls_no_answer"}
    assert rows[82].connect_ms == pytest.approx(3000, abs=1)
    assert rows[83].wait_ms == pytest.approx(8020, abs=2) and rows[83].answers == 0
    assert rows[443].tls_ms == pytest.approx(5020, abs=2)


def test_a_spare_connection_is_not_a_failure(waterfall):
    conv = s.Conv(50000, 443, s.T0)
    conv.up(b.tls_client_hello("app.example.com"), 0.01)
    conv.down(b.tls_server_hello_certificate(b"\x30\x03\x02\x01\x05"), 0.4)
    conv.t += 60
    conv.close()
    row = waterfall(conv.packets).connections[0]
    assert row.outcome == "ok" and row.wait_ms is None
    assert row.tls_ms == pytest.approx(400, abs=1)


@pytest.mark.parametrize("level, code, outcome", [
    (2, 0x28, "tls_failed"),  # fatal handshake_failure
    (1, 0x70, "ok"),          # a warning (unrecognized_name) does not end it
])
def test_only_a_fatal_alert_is_a_failed_handshake(waterfall, level, code, outcome):
    conv = s.Conv(50000, 443, s.T0)
    conv.up(b.tls_client_hello("app.example.com"), 0.01)
    if level == 1:
        conv.down(b.tls_server_hello_certificate(b"\x30\x03\x02\x01\x05"), 0.1)
    conv.down(bytes([0x15, 3, 3, 0, 2, level, code]), 0.2 if level == 1 else 0.3)
    conv.close()
    row = waterfall(conv.packets).connections[0]
    assert row.outcome == outcome and row.tls_ms == pytest.approx(300, abs=1)


def test_protocols_without_turns_get_no_wait(waterfall):
    conv = s.Conv(54100, 7000, s.T0)
    for _ in range(12):
        conv.up(b"a" * 100, 1.7)
        conv.up(b"b" * 100, 1.9)
        conv.down(b"c" * 100, 2.3)
        conv.down(b"d" * 100, 3.1)
    row = waterfall(conv.packets).connections[0]
    assert row.wait_ms is None and row.receive_ms is None and row.outcome == "ok"


def test_one_way_and_midstream_captures_are_left_out(waterfall):
    conv = s.Conv(50000, 9000, s.T0)
    conv.up(b"q" * 200, 0.1)
    conv.down(b"r" * 200, 0.1)
    assert waterfall([p for p in conv.packets if p[1][6:12] == b.MAC_A]).total == 0
    assert waterfall(conv.packets[3:]).total == 0


def test_only_the_slowest_connections_are_sent(waterfall, monkeypatch):
    monkeypatch.setattr(config, "MAX_WATERFALL_ROWS", 2)
    convs = []
    for i in range(5):
        conv = s.Conv(50000 + i, 9000, s.T0 + i)
        conv.up(b"q" * 200, 0.01)
        conv.down(b"r" * 200, 0.1 * (i + 1))
        convs += conv.packets
    result = waterfall(convs)
    assert result.total == 5
    assert [round(r.wait_ms, -2) for r in result.connections] == [500, 400]
