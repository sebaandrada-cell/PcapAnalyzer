"""How the conversations behind the findings went (analysis/digest.py)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app import config
from app.agent.tools import capture_overview, serialize_result
from app.ai_visible import compact
from app.analysis.digest import _chosen
from app.analysis.engine import analyze_pcap
from app.llm.context import build_llm_context
from app.models import Issue
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests import scenarios as s

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")


def _issue(number: int, severity: str, streams: list) -> Issue:
    return Issue(id="i%d" % number, type="t", severity=severity, title="t", detail="d",
                 evidence={"stream_ids": streams})


def _analyze(tmp_path, packets):
    path = tmp_path / "x.pcap"
    b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
    return analyze_pcap(TSHARK, str(path), "x.pcap", path.stat().st_size)


def test_one_finding_does_not_take_every_place(monkeypatch):
    monkeypatch.setattr(config, "MAX_DIGESTS", 4)
    chosen = _chosen([_issue(1, "info", [50, 51]), _issue(2, "warning", list(range(20))),
                      _issue(3, "critical", [7])])
    assert list(chosen) == [7, 0, 1, 2]  # the critical one first, three examples of the next
    assert chosen[7] == ["i3"]


def test_compact_keeps_the_first_stream():
    assert compact([{"stream_id": 0, "resent": 0, "closed_by": None, "x": 3}]) == [{"stream_id": 0, "x": 3}]


@needs_tshark
def test_refused_connection(tmp_path):
    packets = [(s.T0, s.eth(b.tcp(s.C, s.S, 50000, 443, 100, 0, b.SYN, 64000))),
               (s.T0 + 0.01, s.eth(b.tcp(s.S, s.C, 443, 50000, 0, 101, b.RST | b.ACK, 0), False))]
    row = _analyze(tmp_path, packets).conversation_digests[0]
    assert (row.handshake, row.closed, row.closed_by, row.close_frame) == ("refused", "rst", "server", 2)
    assert row.client == s.C + ":50000" and row.issue_ids


@needs_tshark
def test_every_digest_frame_is_real_and_reaches_the_ai(tmp_path):
    for scenario in (s.ping_loss, s.broadcast_storm):  # nothing over TCP: no rows
        assert _analyze(tmp_path, scenario()).conversation_digests == []
    result = _analyze(tmp_path, _stalled())
    row = result.conversation_digests[0]
    assert row.silence_ended_by == "server" and row.silence_s == pytest.approx(3, abs=0.1)
    assert row.slowest_answer_ms == pytest.approx(3000, abs=100)
    assert row.slowest_answer_frame == row.silence_frames[1]
    assert (row.closed, row.close_frame) == ("open", None)
    session = SimpleNamespace(analysis=result, content_allowed=False)
    overview = json.loads(serialize_result(capture_overview(SimpleNamespace(session=session)))[0])
    told = overview["conversation_digests"][0]
    assert told["silence_frames"] == row.silence_frames and "resent_by_client" not in told
    assert build_llm_context(result)["conversation_digests"][0] == told


def _stalled() -> list:
    packets = []
    for i in range(6):
        conv = s.Conv(50000 + i, 8443, s.T0 + i * 10)
        for wait in (2.0, 2.0, 3.0, 2.0):
            conv.up(b"q" * 300, 0.01)
            conv.down(b"r" * 900, wait)
        packets += conv.packets
    return packets
