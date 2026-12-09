"""Network or server: response time split into network RTT and server time."""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.analysis.response_split import ResponseSplitState, build, track
from app.tshark import find_tshark
from tests.pcap_builder import ACK, MAC_A, MAC_B, PSH, SYN, tcp, write_pcap

CLIENT = "10.0.0.10"
SLOW_APP = "10.0.0.20"     # fast network, slow server
FAR = "203.0.113.30"       # slow network, fast server


def _eth(payload: bytes, forward: bool) -> bytes:
    return (MAC_B + MAC_A if forward else MAC_A + MAC_B) + b"\x08\x00" + payload


def _http_exchange(server: str, sport: int, t0: float, rtt: float, think: float):
    """Handshake, GET and a 200 OK as seen from the client."""
    get = b"GET /report HTTP/1.1\r\nHost: app\r\n\r\n"
    body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    c_isn, s_isn = 1000, 5000
    return [
        (t0, _eth(tcp(CLIENT, server, sport, 80, c_isn, 0, SYN), True)),
        (t0 + rtt, _eth(tcp(server, CLIENT, 80, sport, s_isn, c_isn + 1, SYN | ACK), False)),
        (t0 + rtt + 0.0001, _eth(tcp(CLIENT, server, sport, 80, c_isn + 1, s_isn + 1, ACK), True)),
        (t0 + rtt + 0.0002, _eth(tcp(CLIENT, server, sport, 80, c_isn + 1, s_isn + 1, PSH | ACK,
                                     payload=get), True)),
        (t0 + 2 * rtt + think, _eth(tcp(server, CLIENT, 80, sport, s_isn + 1, c_isn + 1 + len(get),
                                        PSH | ACK, payload=body), False)),
    ]


class TestEndToEnd:
    @pytest.fixture
    def rows(self, tmp_path):
        tshark = find_tshark()
        if not tshark:
            pytest.skip("tshark not installed")
        pkts = []
        for i in range(4):
            pkts += _http_exchange(SLOW_APP, 40000 + i, 1.0 + i * 5, rtt=0.004, think=1.5)
            pkts += _http_exchange(FAR, 41000 + i, 2.0 + i * 5, rtt=0.250, think=0.010)
        pkts.sort(key=lambda p: p[0])
        pcap = tmp_path / "split.pcap"
        write_pcap(str(pcap), pkts)
        result = analyze_pcap(tshark, str(pcap), "split.pcap", pcap.stat().st_size)
        return {r.server: r for r in result.response_split}

    def test_slow_server_on_a_fast_network(self, rows):
        row = rows[SLOW_APP]
        assert row.protocols == ["HTTP"]
        assert row.network_ms == pytest.approx(4.1, abs=0.5)
        assert row.server_ms == pytest.approx(1504, abs=5)
        assert row.verdict == "server"
        assert row.samples == 4 and row.network_samples == 4

    def test_fast_server_on_a_slow_network(self, rows):
        row = rows[FAR]
        assert row.network_ms == pytest.approx(250, abs=1)
        assert row.server_ms == pytest.approx(260, abs=2)
        assert row.server_think_ms == pytest.approx(10, abs=2)
        assert row.verdict == "network"

    def test_slowest_server_first(self, rows):
        assert list(rows) == [SLOW_APP, FAR]


class TestVerdict:
    def _row(self, responses, rtts, protocol="HTTP"):
        state = ResponseSplitState()
        return build(state, [("s", r) for r in rtts], [("s", r) for r in responses] if protocol == "HTTP" else [],
                     [("s", r) for r in responses] if protocol == "DNS" else [])

    def test_fast_everything(self):
        assert self._row([0.02] * 5, [0.005] * 5)[0].verdict == "fast"

    def test_both_slow(self):
        assert self._row([0.6] * 5, [0.2] * 5)[0].verdict == "both"

    def test_no_handshake_means_unknown(self):
        row = self._row([0.9] * 5, [], protocol="DNS")[0]
        assert row.verdict == "unknown" and row.network_ms is None and row.server_think_ms is None

    def test_too_few_samples_are_left_out(self):
        assert self._row([1.0] * (config.NETAPP_MIN_SAMPLES - 1), [0.01]) == []

    def test_p95_and_median(self):
        row = self._row([0.1] * 9 + [5.0], [0.01])[0]
        assert row.server_ms == 100.0
        assert row.server_p95_ms == 5000.0

    def test_smb2_and_ldap_times_come_from_the_server(self):
        state = ResponseSplitState()
        for _ in range(3):
            track(state, {"smb2_time": ["0.8"]}, ["eth", "ip", "tcp", "smb2"], "10.0.0.5")
            track(state, {"ldap_time": ["0.002"]}, ["eth", "ip", "tcp", "ldap"], "10.0.0.6")
        rows = {r.server: r for r in build(state, [("10.0.0.5", 0.001)], [], [])}
        assert rows["10.0.0.5"].protocols == ["SMB2"]
        assert rows["10.0.0.5"].verdict == "server"
        assert rows["10.0.0.6"].protocols == ["LDAP"]

    def test_server_count_is_capped(self, monkeypatch):
        monkeypatch.setattr(config, "MAX_NETAPP_SERVERS", 2)
        state = ResponseSplitState()
        build(state, [], [("10.0.0.%d" % i, 0.1) for i in range(5)], [])
        assert len(state.samples) == 2 and state.truncated
