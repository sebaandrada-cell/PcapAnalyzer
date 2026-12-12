"""VoIP: SIP call failures, unanswered INVITEs, REGISTER failures, one-way
audio and RTP loss/jitter, on the synthetic capture of
``pcap_builder.build_voip_packets`` (described there)."""
from __future__ import annotations

import json

import pytest

from app import config
from app.analysis import analyze_pcap
from app.analysis import engine
from app.analysis.voip import parse_rtp_streams
from app.tshark import find_tshark
from tests.pcap_builder import PBX, PHONE, SILENT_PBX, build_voip_packets, write_pcap

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")


@pytest.fixture(scope="module")
def voip_result(tmp_path_factory):
    path = tmp_path_factory.mktemp("voip") / "voip.pcap"
    write_pcap(str(path), build_voip_packets())
    return analyze_pcap(TSHARK, str(path), "voip.pcap", path.stat().st_size)


def _issues(result, kind):
    return [i for i in result.issues if i.type == kind]


@needs_tshark
class TestSip:
    def test_failed_call_counts_only_real_failures(self, voip_result):
        (issue,) = _issues(voip_result, "sip_call_failures")
        assert issue.severity == "warning"
        ev = issue.evidence
        # 503 fails; 486 busy is the user's; the 401 before a 200 is a normal challenge.
        assert ev["failed_calls"] == 1
        assert ev["user_ended_calls"] == 1
        assert ev["answered_calls"] == 3
        assert ev["by_server_and_code"] == [{"server": PBX, "code": 503, "calls": 1}]
        assert "503" in issue.detail and "troncal" in issue.detail
        assert "trunk" in issue.detail_en

    def test_unanswered_invite(self, voip_result):
        (issue,) = _issues(voip_result, "sip_no_response")
        assert issue.evidence["server"] == SILENT_PBX
        assert issue.evidence["resends"] == 2
        assert issue.evidence["callers"] == [PHONE]

    def test_register_failure_ignores_the_challenge(self, voip_result):
        (issue,) = _issues(voip_result, "sip_register_failure")
        assert issue.evidence == {"registrar": PBX, "code": 403, "answers": 1, "clients": [PHONE]}
        assert "contraseña" in issue.detail

    def test_no_numbers_or_call_ids_in_the_findings(self, voip_result):
        # The packet list (the user's own Info column) is the only place they show.
        text = json.dumps(voip_result.model_dump(exclude={"packet_list"}), ensure_ascii=False)
        for secret in ("sip:100@", "sip:200@", "example.test", "call-oneway", "call-503", "reg-1"):
            assert secret not in text

    def test_ai_sees_sip_codes_but_not_numbers(self, tmp_path):
        from app.mcp_tools import LocalCaptures

        path = tmp_path / "voip.pcap"
        write_pcap(str(path), build_voip_packets())
        tools = LocalCaptures(TSHARK)
        cid = json.loads(tools.call("analyze_capture", {"path": str(path)})[0])["capture_id"]
        text, is_error = tools.call("filter_packets", {
            "capture_id": cid, "display_filter": "sip",
            "fields": ["_ws.col.info", "sip.Status-Code", "sip.CSeq.method"]})
        assert not is_error
        assert "503" in text and "REGISTER" in text
        assert "sip:200@" not in text and "example.test" not in text
        text, is_error = tools.call("filter_packets", {
            "capture_id": cid, "display_filter": "sip", "fields": ["sip.From"]})
        assert is_error


@needs_tshark
class TestRtp:
    def test_one_way_audio(self, voip_result):
        (issue,) = _issues(voip_result, "rtp_one_way")
        assert issue.evidence["src"] == PHONE and issue.evidence["dst"] == PBX
        assert issue.evidence["nat_boundary"] is True
        assert issue.evidence["streams"][0]["dst_port"] == 50000
        assert "SIP ALG" in issue.detail

    def test_choppy_stream(self, voip_result):
        (issue,) = _issues(voip_result, "rtp_quality")
        ev = issue.evidence
        assert issue.severity == "critical"  # about 10 % loss
        assert ev["src"] == PHONE and 20 <= ev["lost"] <= 25
        assert 8.0 <= ev["lost_pct"] <= 10.0
        assert ev["mean_jitter_ms"] >= config.RTP_JITTER_WARN_MS
        assert issue.conversation == "%s:40002 -> %s:50002" % (PHONE, PBX)

    def test_thresholds_are_configurable(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "RTP_LOSS_WARN_PCT", 50.0)
        monkeypatch.setattr(config, "RTP_LOSS_CRIT_PCT", 60.0)
        monkeypatch.setattr(config, "RTP_JITTER_WARN_MS", 100.0)
        path = tmp_path / "voip.pcap"
        write_pcap(str(path), build_voip_packets())
        result = analyze_pcap(TSHARK, str(path), "voip.pcap", path.stat().st_size)
        assert not _issues(result, "rtp_quality")

    def test_no_rtp_no_second_pass(self, sample_pcap, monkeypatch):
        def boom(*args, **kwargs):
            raise AssertionError("rtp,streams must not run without RTP")
        monkeypatch.setattr(engine, "collect_rtp_streams", boom)
        result = analyze_pcap(TSHARK, str(sample_pcap), "sample.pcap", sample_pcap.stat().st_size)
        assert not [i for i in result.issues if i.type.startswith(("rtp_", "sip_"))]

    def test_failed_second_pass_is_reported(self, tmp_path, monkeypatch):
        monkeypatch.setattr(engine, "collect_rtp_streams", lambda *a, **k: ([], False))
        path = tmp_path / "voip.pcap"
        write_pcap(str(path), build_voip_packets())
        result = analyze_pcap(TSHARK, str(path), "voip.pcap", path.stat().st_size)
        assert "rtp_streams" in result.meta.truncated_sections
        assert _issues(result, "sip_call_failures")  # SIP comes from the first pass


# tshark 4.2.2 output, with a duplicate-heavy stream (negative loss) and a
# dynamic payload type.
TAP_TEXT = """
========================= RTP Streams ========================
   Start time      End time     Src IP addr  Port    Dest IP addr  Port       SSRC          Payload  Pkts         Lost   Min Delta(ms)  Mean Delta(ms)   Max Delta(ms)  Min Jitter(ms) Mean Jitter(ms)  Max Jitter(ms) Problems?
    10.101000     15.081000    203.0.113.10 50002    192.168.1.50 40002 0x2222BBBB            g711U   250     0 (0.0%)          20.000          20.000          20.000           0.000           0.000           0.000
    10.100000     15.120000    192.168.1.50 40002    203.0.113.10 50002 0x1111AAAA            g711U   226    24 (9.6%)          20.000          22.311          40.000           0.000          33.089          36.614 X
     0.100000      5.080000      2001:db8::1 40000      2001:db8::2 50000 0x0000BEEF               96   252    -2 (-0.8%)          0.000          19.841          20.000           0.000           0.120           0.400
==============================================================
"""


def test_parse_rtp_streams():
    streams, cut = parse_rtp_streams(TAP_TEXT)
    assert not cut and len(streams) == 3
    choppy = streams[1]
    assert (choppy.src, choppy.src_port, choppy.dst, choppy.dst_port) == ("192.168.1.50", 40002, "203.0.113.10", 50002)
    assert choppy.ssrc == "0x1111aaaa" and choppy.payload == "g711U"
    assert (choppy.packets, choppy.lost, choppy.lost_pct) == (226, 24, 9.6)
    assert choppy.mean_jitter_ms == pytest.approx(33.089) and choppy.max_delta_ms == 40.0
    v6 = streams[2]
    assert v6.src == "2001:db8::1" and v6.payload == "96" and v6.lost == -2


def test_parse_rtp_streams_cap(monkeypatch):
    monkeypatch.setattr(config, "VOIP_MAX_STREAMS", 2)
    streams, cut = parse_rtp_streams(TAP_TEXT)
    assert cut and len(streams) == 2
