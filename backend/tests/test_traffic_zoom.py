"""Traffic chart, closer: a burst that per-second buckets hide."""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.analysis.traffic_zoom import build_traffic_window, frame_range
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests import scenarios as s

TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")


def _write(tmp_path, packets):
    path = tmp_path / "zoom.pcap"
    b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
    return path


@pytest.fixture
def bursts(tmp_path):
    path = _write(tmp_path, s.microbursts())  # 400 packets in 4.8 ms, every 3 s
    return str(path), analyze_pcap(TSHARK, str(path), "zoom.pcap", path.stat().st_size)


def test_zoom_shows_the_burst(bursts):
    path, analysis = bursts
    window = build_traffic_window(TSHARK, path, analysis, 3.0, 3.024)
    assert window.width == pytest.approx(0.0001)
    assert sum(k.packets for k in window.buckets) == 400
    assert max(k.t for k in window.buckets) < 3.005
    first = window.buckets[0]
    assert first.first_frame == 401 and first.last_frame == 400 + first.packets
    assert first.bytes == first.packets * 1442


def test_window_edges(bursts):
    path, analysis = bursts
    assert build_traffic_window(TSHARK, path, analysis, 1.2, 1.4).buckets == []
    assert frame_range(analysis, 100, 200) is None
    assert frame_range(analysis, 3.0, 3.5) == (401, 800)
    # The window is [start, end): neighbours do not count a packet twice.
    halves = [build_traffic_window(TSHARK, path, analysis, *w) for w in ((3.0, 3.0024), (3.0024, 3.0048))]
    assert sum(k.packets for w in halves for k in w.buckets) == 400


def test_packet_limit(bursts, monkeypatch):
    monkeypatch.setattr(config, "TRAFFIC_ZOOM_MAX_PACKETS", 50)
    window = build_traffic_window(TSHARK, bursts[0], bursts[1], 3.0, 3.024)
    assert window.truncated and sum(k.packets for k in window.buckets) == 50


def test_retransmissions_match_the_analysis(tmp_path):
    path = _write(tmp_path, s.idle_cut_in_silence())
    analysis = analyze_pcap(TSHARK, str(path), "zoom.pcap", path.stat().st_size)
    end = analysis.summary.duration_seconds + 1
    window = build_traffic_window(TSHARK, str(path), analysis, 0, end)
    total = sum(p.retransmissions for p in analysis.time_series)
    assert total > 0 and sum(k.retransmissions for k in window.buckets) == total


def test_endpoint(client, tmp_path):
    path = _write(tmp_path, s.healthy_https())
    with open(path, "rb") as fh:
        body = client.post("/analyze", files={"file": ("z.pcap", fh, "application/octet-stream")}).json()
    url = "/sessions/%s/traffic" % body["session"]["id"]
    ok = client.get(url, params={"start": 0, "end": 1})
    assert ok.status_code == 200 and ok.json()["buckets"]
    for bad in ({"start": 1, "end": 1}, {"start": 2, "end": 1}, {"start": -1, "end": 1}, {"start": 0, "end": "nan"},
                {"start": 0}):
        assert client.get(url, params=bad).status_code == 422
    assert client.get("/sessions/nope/traffic", params={"start": 0, "end": 1}).status_code == 404
