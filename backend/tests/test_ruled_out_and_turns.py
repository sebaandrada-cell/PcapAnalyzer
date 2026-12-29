"""Response times without decrypting, and the list of what was ruled out."""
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
def analyze(tmp_path):
    def run(packets):
        path = tmp_path / "turns.pcap"
        b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
        return analyze_pcap(TSHARK, str(path), "turns.pcap", path.stat().st_size)
    return run


def test_encrypted_service_is_timed(analyze):
    times = analyze(s.slow_https_server()).response_times
    assert len(times.services) == 1
    service = times.services[0]
    assert (service.server, service.port, service.encrypted, service.responses) == (s.S, 443, True, 18)
    assert service.median_ms == pytest.approx(2520, abs=5)
    assert service.network_ms == pytest.approx(20, abs=1)
    assert times.total_points == len(times.points) == 18
    assert all(p.frame > 0 for p in times.points)


def test_response_split_covers_encrypted_traffic(analyze):
    row = next(r for r in analyze(s.slow_https_server()).response_split if r.server == s.S)
    assert row.protocols == ["TLS"] and row.verdict == "server"


def test_session_tickets_are_not_answers(analyze):
    service = analyze(s.healthy_tls13_tickets()).response_times.services[0]
    assert service.responses == 5
    assert service.median_ms == pytest.approx(40, abs=2)


def test_a_retransmission_spoils_the_turn(analyze):
    conv = s.Conv(54000, 9000, s.T0)
    for lost in (False, True, False):
        conv.up(b"q" * 200, 0.5)
        if lost:
            conv.cseq -= 200
            conv.up(b"q" * 200, 1.5)
        conv.down(b"r" * 200, 0.03)
    service = analyze(conv.packets).response_times.services[0]
    assert service.responses == 2 and service.max_ms < 100


def test_sides_that_do_not_take_turns_are_left_out(analyze):
    conv = s.Conv(54100, 7000, s.T0)
    for _ in range(12):
        conv.up(b"a" * 100, 1.7)
        conv.up(b"b" * 100, 1.9)
        conv.down(b"c" * 100, 2.3)
        conv.down(b"d" * 100, 3.1)
    result = analyze(conv.packets)
    assert result.response_times.services == []
    assert not [i for i in result.issues if i.type == "tcp_slow_response"]


def test_chart_points_are_capped_and_keep_the_slowest(analyze, monkeypatch):
    monkeypatch.setattr(config, "MAX_TURN_POINTS", 9)
    conv = s.Conv(54200, 9000, s.T0)
    for i in range(60):
        conv.up(b"q" * 200, 0.05)
        conv.down(b"r" * 200, 0.9 if i == 30 else 0.02)
    times = analyze(conv.packets).response_times
    assert times.total_points == 60 and len(times.points) == 9
    assert max(p.wait_ms for p in times.points) == pytest.approx(900, abs=2)


def _by_code(result):
    return {c.code: c for c in result.ruled_out}


def test_healthy_traffic_is_ruled_out_with_figures(analyze):
    checks = _by_code(analyze(s.healthy_https()))
    assert checks["loss"].status == checks["blocked"].status == checks["server"].status == "ok"
    assert checks["blocked"].seen == 5 and checks["loss"].value == 0
    assert checks["latency"].value == pytest.approx(20, abs=1)


def test_absent_traffic_is_not_called_healthy(analyze):
    checks = _by_code(analyze(s.healthy_https()))
    assert checks["dns"].status == checks["dhcp"].status == checks["mtu"].status == "no_data"


def test_a_finding_is_never_ruled_out(analyze):
    assert "server" not in _by_code(analyze(s.slow_https_server()))
    assert "blocked" not in _by_code(analyze(s.idle_cut_with_reset()))
    assert "receiver" not in _by_code(analyze(s.no_window_scaling()))


def test_one_way_capture_rules_nothing_out_about_tcp(analyze):
    one_way = [p for p in s.healthy_https() if p[1][6:12] == b.MAC_A]
    assert all(c.status != "ok" for c in analyze(one_way).ruled_out if c.code in ("loss", "blocked", "mtu"))
