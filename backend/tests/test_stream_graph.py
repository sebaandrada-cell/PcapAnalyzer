"""TCP graph of one conversation: what limits the transfer."""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.analysis.stream_graph import build_stream_graph
from app.tshark import find_tshark
from tests.pcap_builder import ACK, MAC_A, MAC_B, PSH, SYN, tcp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

CLIENT, SERVER = "10.0.0.10", "10.0.0.20"
SEG = 1000


def _eth(payload: bytes, forward: bool) -> bytes:
    return (MAC_B + MAC_A if forward else MAC_A + MAC_B) + b"\x08\x00" + payload


def _transfer(sport, *, client_window, burst, rounds, rtt=0.02, gap=0.0, lose_every=0):
    """The client uploads ``rounds`` bursts of ``burst`` segments; the server
    ACKs each burst one RTT later and advertises ``client_window``.
    ``lose_every`` makes every n-th burst lose its first segment, which the
    client sends again after the ACK. ``gap`` is idle time between bursts."""
    c_isn, s_isn = 1000, 9000
    t = 1.0
    pkts = [
        (t, _eth(tcp(CLIENT, SERVER, sport, 5001, c_isn, 0, SYN, window=64240), True)),
        (t + rtt, _eth(tcp(SERVER, CLIENT, 5001, sport, s_isn, c_isn + 1, SYN | ACK, window=client_window), False)),
        (t + rtt + 0.0001, _eth(tcp(CLIENT, SERVER, sport, 5001, c_isn + 1, s_isn + 1, ACK, window=64240), True)),
    ]
    seq = c_isn + 1
    t += rtt + 0.001
    payload = b"x" * SEG
    for r in range(rounds):
        lost = lose_every and r % lose_every == 0
        start = seq
        for i in range(burst):
            if not (lost and i == 0):
                pkts.append((t + i * 0.0001, _eth(tcp(CLIENT, SERVER, sport, 5001, seq, s_isn + 1,
                                                      PSH | ACK, window=64240, payload=payload), True)))
            seq += SEG
        t += rtt
        if lost:
            # duplicate ACK for the hole, then the retransmission and the full ACK
            pkts.append((t, _eth(tcp(SERVER, CLIENT, 5001, sport, s_isn + 1, start, ACK, window=client_window), False)))
            # Resent after a retransmission timeout (well past the RTT, so no
            # tshark version can take it for an out-of-order segment).
            t += 0.25
            pkts.append((t, _eth(tcp(CLIENT, SERVER, sport, 5001, start, s_isn + 1, PSH | ACK,
                                     window=64240, payload=payload), True)))
            t += rtt
        pkts.append((t, _eth(tcp(SERVER, CLIENT, 5001, sport, s_isn + 1, seq, ACK, window=client_window), False)))
        t += 0.0005 + gap
    return pkts


def _graph(tmp_path, pkts, stream=0):
    tshark = find_tshark()
    path = tmp_path / "g.pcap"
    write_pcap(str(path), sorted(pkts, key=lambda p: p[0]))
    analysis = analyze_pcap(tshark, str(path), "g.pcap", path.stat().st_size)
    return build_stream_graph(tshark, str(path), analysis, stream)


@needs_tshark
class TestVerdicts:
    def test_receiver_window_limits(self, tmp_path):
        # The server only allows 4 segments in flight and the client always sends 4.
        graph = _graph(tmp_path, _transfer(40000, client_window=4 * SEG, burst=4, rounds=30))
        up = graph.a_to_b
        assert graph.a == "%s:40000" % CLIENT and graph.b == "%s:5001" % SERVER
        assert up.bytes == 120 * SEG and up.data_packets == 120
        assert up.max_in_flight == 4 * SEG
        assert up.verdict == "receiver_window"
        assert up.window_full_pct >= 20
        assert graph.b_to_a.verdict == "few_data"
        assert not graph.window_scaling_unknown

    def test_losses(self, tmp_path):
        graph = _graph(tmp_path, _transfer(40001, client_window=64240, burst=4, rounds=30, lose_every=3))
        up = graph.a_to_b
        assert up.retransmissions == 10
        assert up.verdict == "loss"
        assert sum(p.ab_retrans for p in graph.points) == 10

    def test_sender_does_not_fill_the_window(self, tmp_path):
        # One segment at a time with idle gaps, against a 64 KB window.
        graph = _graph(tmp_path, _transfer(40002, client_window=64240, burst=1, rounds=40, gap=0.05))
        assert graph.a_to_b.verdict == "sender"
        assert graph.a_to_b.window_full_pct == 0

    def test_points_cover_the_stream(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "TCPGRAPH_BUCKETS", 50)
        graph = _graph(tmp_path, _transfer(40003, client_window=4 * SEG, burst=4, rounds=30))
        assert len(graph.points) <= 51
        total_bits = sum(p.ab_bps for p in graph.points) * graph.bucket_s
        assert total_bits == pytest.approx(120 * SEG * 8, rel=0.01)
        windows = {p.ab_window for p in graph.points if p.ab_window is not None}
        assert windows == {4 * SEG}

    def test_capture_started_mid_connection(self, tmp_path):
        pkts = _transfer(40006, client_window=4 * SEG, burst=4, rounds=30)[3:]  # no handshake
        assert _graph(tmp_path, pkts).window_scaling_unknown

    def test_unknown_stream(self, tmp_path):
        assert _graph(tmp_path, _transfer(40004, client_window=4000, burst=1, rounds=2), stream=7) is None

    def test_capped(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "TCPGRAPH_MAX_PACKETS", 10)
        graph = _graph(tmp_path, _transfer(40005, client_window=4 * SEG, burst=4, rounds=30))
        assert graph.truncated
        assert graph.a_to_b.data_packets <= 10


@needs_tshark
class TestApi:
    def test_graph_endpoint(self, client, tmp_path):
        path = tmp_path / "g.pcap"
        write_pcap(str(path), sorted(_transfer(40000, client_window=4 * SEG, burst=4, rounds=30), key=lambda p: p[0]))
        with open(path, "rb") as fh:
            body = client.post("/analyze", files={"file": ("g.pcap", fh, "application/octet-stream")}).json()
        sid = body["session"]["id"]
        response = client.get("/sessions/%s/streams/0/graph" % sid)
        assert response.status_code == 200, response.text
        assert response.json()["a_to_b"]["verdict"] == "receiver_window"
        assert client.get("/sessions/%s/streams/9/graph" % sid).status_code == 404
        assert client.get("/sessions/%s/streams/-1/graph" % sid).status_code == 422
        assert client.get("/sessions/nope/streams/0/graph").status_code == 404
