"""Diagnosis bench: every fault is explained, every healthy capture stays quiet."""
from __future__ import annotations

import pytest

from app.analysis.engine import analyze_pcap
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests import scenarios

TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

# What today's engine says about a gap without explaining it.
_SIDE_NOTES = {"insecure_protocol", "tcp_resets"}


@pytest.fixture
def analyze(tmp_path):
    def run(packets):
        path = tmp_path / "scenario.pcap"
        b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
        return analyze_pcap(TSHARK, str(path), "scenario.pcap", path.stat().st_size)
    return run


@pytest.mark.parametrize("name", [n for n, (_, found) in scenarios.FAULTS.items() if found])
def test_fault_is_explained_with_proof(analyze, name):
    build, expected = scenarios.FAULTS[name]
    issues = [i for i in analyze(build()).issues if i.type == expected]
    assert len(issues) == 1
    assert issues[0].severity in ("critical", "warning")
    assert issues[0].proof is not None and issues[0].proof.frames > 0


@pytest.mark.parametrize("name", [n for n, (_, found) in scenarios.FAULTS.items() if not found])
def test_known_gaps(analyze, name):
    """When a detector starts covering one of these, name it in FAULTS."""
    found = {i.type for i in analyze(scenarios.FAULTS[name][0]()).issues} - _SIDE_NOTES
    assert not found


@pytest.mark.parametrize("name", list(scenarios.HEALTHY))
def test_healthy_capture_gives_no_alarm(analyze, name):
    issues = analyze(scenarios.HEALTHY[name]()).issues
    assert [i.type for i in issues if i.severity != "info"] == []


def test_idle_cut_narrows_the_timeout(analyze):
    """A shorter silence that was survived bounds the timeout from below."""
    healthy = scenarios.Conv(52000, 1433, scenarios.T0)
    for wait in (0, 600):
        healthy.up(b"q" * 80, wait)
        healthy.down(b"r" * 80, 0.03)
    healthy.close()
    issue = next(i for i in analyze(scenarios.idle_cut_with_reset() + healthy.packets).issues
                 if i.type == "tcp_idle_cut")
    assert issue.evidence["survived_idle_s"] == pytest.approx(600, abs=1)
    assert issue.evidence["shortest_idle_s"] == pytest.approx(3600, abs=1)
    assert issue.evidence["resets"] == 3


def test_idle_cut_needs_both_directions(analyze):
    """A capture that only sees one side cannot tell that nobody answered."""
    one_way = [p for p in scenarios.idle_cut_in_silence() if p[1][6:12] == b.MAC_A]
    assert not [i for i in analyze(one_way).issues if i.type == "tcp_idle_cut"]


def test_small_transfer_without_scaling_is_not_reported(analyze):
    packets = scenarios._bulk(b.mss_option(1460), rounds=2)
    assert not [i for i in analyze(packets).issues if i.type == "tcp_no_window_scaling"]


def test_scaling_ceiling_and_side(analyze):
    issue = next(i for i in analyze(scenarios.no_window_scaling()).issues
                 if i.type == "tcp_no_window_scaling")
    assert issue.evidence["missing_in"] == "server"
    assert issue.evidence["ceiling_mbps"] == pytest.approx(3.5, abs=0.1)


def test_no_sack_only_with_losses(analyze):
    conv = scenarios.Conv(53000, 443, scenarios.T0, server_options=b.mss_option(1460))
    for _ in range(6):
        conv.down(b"d" * 1000, 0.01)
        conv.sseq -= 1000
        conv.down(b"d" * 1000, 0.4)
        conv.ack(True, 0.001)
    found = [i for i in analyze(conv.packets).issues if i.type == "tcp_no_sack"]
    assert len(found) == 1 and found[0].severity == "info"
