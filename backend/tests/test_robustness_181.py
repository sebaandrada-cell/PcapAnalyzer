"""Failures found by running the app over Wireshark's public test captures and
over ordinary mid-size ones (1.8.1)."""
from __future__ import annotations

import json
import struct
from types import SimpleNamespace

import pytest

from app import config, tshark
from app.agent import runner
from app.agent.demo import evidence_filter
from app.agent.tools import ToolContext, execute_tool, serialize_result
from app.analysis import analyze_pcap
from app.analysis.engine import CaptureState, _build_tls_sessions, _consume_packet
from app.detectors import dns_problems, tcp_handshake
from app.guards import llm_budget
from app.llm.service import AIServiceError, map_api_error
from app.models import Issue
from app.tshark import TsharkError, find_tshark
from tests.pcap_builder import (
    ACK, MAC_A, MAC_B, PSH, SYN, dns_query, dns_response, ipv4, tcp, udp, write_pcap,
)
from tests.test_llm import make_analysis

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")


def _analyze(path):
    return analyze_pcap(find_tshark(), str(path), path.name, path.stat().st_size)


# ---- captures cut in the middle of a packet ---------------------------------------
@pytest.fixture
def cut_pcap(tmp_path, sample_pcap):
    path = tmp_path / "cut.pcap"
    path.write_bytes(sample_pcap.read_bytes()[:-7])
    return path


@needs_tshark
def test_cut_capture_is_analysed_up_to_the_cut(cut_pcap, sample_pcap):
    whole, cut = _analyze(sample_pcap), _analyze(cut_pcap)
    assert cut.summary.packets == whole.summary.packets - 1
    note = next(n for n in cut.capture_quality.notes if n.code == "cut_short")
    assert note.severity == "info" and str(cut.summary.packets) in note.detail_en
    assert all(n.code != "cut_short" for n in whole.capture_quality.notes)


@needs_tshark
def test_agent_tools_work_on_a_cut_capture(cut_pcap):
    ctx = ToolContext(SimpleNamespace(analysis=_analyze(cut_pcap), content_allowed=False),
                      str(cut_pcap), find_tshark())
    stats = execute_tool(ctx, "statistics", {"kind": "conversations_tcp"})
    assert not stats.is_error and stats.content["rows"]
    packets = execute_tool(ctx, "filter_packets", {"display_filter": "dns", "fields": ["ip.src"]})
    assert not packets.is_error and packets.content["rows"]


@needs_tshark
def test_capture_cut_before_its_first_packet_is_an_error(tmp_path, sample_pcap):
    path = tmp_path / "header.pcap"
    path.write_bytes(sample_pcap.read_bytes()[:30])
    with pytest.raises(TsharkError) as exc:
        _analyze(path)
    assert "cortada" in str(exc.value)


def _fake_tshark(tmp_path, script: str) -> str:
    path = tmp_path / "tshark"
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    return str(path)


def test_tshark_crash_is_explained_without_noise(tmp_path):
    fake = _fake_tshark(tmp_path, 'echo "Running as user \\"root\\"." >&2\nkill -SEGV $$\n')
    with pytest.raises(TsharkError) as exc:
        list(tshark.iter_packets(fake, "/tmp/secret-upload.pcap"))
    assert "señal 11" in str(exc.value) and "Running as" not in str(exc.value)


def test_tshark_error_hides_the_temporary_path(tmp_path):
    fake = _fake_tshark(tmp_path, 'echo "Running as user \\"root\\"." >&2\n'
                                  'echo "tshark: The file \\"$2\\" is odd." >&2\nexit 3\n')
    with pytest.raises(TsharkError) as exc:
        list(tshark.iter_packets(fake, "/tmp/work/up.pcap"))
    assert "/tmp/work" not in str(exc.value) and "Running as" not in str(exc.value)
    assert '"up.pcap" is odd' in str(exc.value)


def test_one_oversized_packet_does_not_stop_the_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(tshark, "MAX_EK_LINE_BYTES", 100_000)
    fake = _fake_tshark(tmp_path, (
        "echo '{\"layers\":{\"n\":[\"1\"]}}'\n"
        "printf '{\"layers\":{\"n\":[\"'; head -c 400000 /dev/zero | tr '\\0' 'x'; echo '\"]}}'\n"
        "echo '{\"layers\":{\"n\":[\"3\"]}}'\n"))
    dropped = []
    packets = list(tshark.iter_packets(fake, "x.pcap", on_oversized=lambda: dropped.append(1)))
    assert [p["n"] for p in packets] == [["1"], ["3"]] and dropped == [1]


# ---- TLS version -------------------------------------------------------------------
def _tls(ts, src, dst, **fields):
    layers = {"frame_time_epoch": [str(ts)], "frame_len": ["100"], "tcp_stream": ["0"],
              "frame_protocols": ["eth:ethertype:ip:tcp:tls"], "ip_src": [src], "ip_dst": [dst],
              "tcp_srcport": ["40000"], "tcp_dstport": ["443"]}
    layers.update({k: [v] for k, v in fields.items()})
    return layers


@pytest.mark.parametrize("suite,version,cipher", [
    ("0x1301", "TLS 1.3", "TLS_AES_128_GCM_SHA256"),
    ("0xc02f", "TLS 1.2", "ECDHE_RSA_AES_128_GCM_SHA256"),
])
def test_tls_version_comes_from_the_server_hello(suite, version, cipher):
    state = CaptureState()
    _consume_packet(state, _tls(1, "10.0.0.1", "10.0.0.2", tls_handshake_type="1",
                                tls_handshake_version="0x0303", tls_handshake_ciphersuite="0x1302"))
    assert _build_tls_sessions(state)[0].cipher is None  # only offered so far
    _consume_packet(state, _tls(2, "10.0.0.2", "10.0.0.1", tls_handshake_type="2",
                                tls_handshake_version="0x0303", tls_handshake_ciphersuite=suite))
    _consume_packet(state, _tls(3, "10.0.0.1", "10.0.0.2", tls_record_version="0x0303"))
    session = _build_tls_sessions(state)[0]
    assert (session.version, session.cipher) == (version, cipher)


# ---- traffic inside a tunnel ---------------------------------------------------------
def _gre(inner: bytes, a: str, b: str) -> bytes:
    """The IP packet ``inner`` inside GRE between gateways a and b, as a frame."""
    return MAC_B + MAC_A + b"\x08\x00" + ipv4(a, b, 47, struct.pack("!HH", 0, 0x0800) + inner)


@needs_tshark
def test_dns_and_tcp_inside_gre_name_the_hosts_not_the_gateways(tmp_path):
    gw_a, gw_b, host, dns = "203.0.113.1", "203.0.113.2", "10.1.0.5", "10.2.0.53"
    path = tmp_path / "gre.pcap"
    write_pcap(str(path), [
        (1.0, _gre(udp(host, dns, 5000, 53, dns_query(7, "a.example")), gw_a, gw_b)),
        (1.01, _gre(udp(dns, host, 53, 5000, dns_response(7, "a.example", "10.2.0.9")), gw_b, gw_a)),
        (1.02, _gre(udp(host, dns, 5001, 53, dns_query(8, "b.example")), gw_a, gw_b)),
        (1.03, _gre(tcp(host, "10.2.0.9", 6000, 80, 1, 0, SYN), gw_a, gw_b)),
        (1.04, _gre(tcp("10.2.0.9", host, 80, 6000, 1, 2, SYN | ACK), gw_b, gw_a)),
        (1.05, _gre(tcp(host, "10.2.0.9", 6000, 80, 2, 2, PSH | ACK,
                        payload=b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n"), gw_a, gw_b)),
    ])
    result = _analyze(path)
    assert {(q.name, q.client, q.server) for q in result.dns_queries} == {
        ("a.example", host, dns), ("b.example", host, dns)}
    assert {(c.src, c.dst) for c in result.conversations.udp} == {(host, dns)}
    assert [(c.src, c.dst) for c in result.conversations.tcp] == [(host, "10.2.0.9")]
    assert [(h.client, h.server) for h in result.http_requests] == [(host, "10.2.0.9")]
    assert [(t.type, t.peer_a) for t in result.tunnels] == [("gre", gw_a)]
    unanswered = [i for i in result.issues if i.type == "dns_unanswered"]
    assert [i.evidence["server"] for i in unanswered] == [dns]


# ---- the agent's overview of a mid-size capture ---------------------------------------
def test_overview_of_a_big_capture_keeps_its_tables(monkeypatch):
    monkeypatch.setattr(config, "TOOL_MAX_OUTPUT_BYTES", 30_000)  # 200 rows without zeros fit in the default
    analysis = make_analysis()
    conv = analysis.conversations.tcp[0]
    analysis.conversations.tcp = [conv.model_copy(update={"stream_id": i}) for i in range(500)]
    ctx = ToolContext(SimpleNamespace(analysis=analysis, content_allowed=False), "", "")
    text, truncated = serialize_result(execute_tool(ctx, "capture_overview", {}))
    data = json.loads(text)
    assert truncated and len(text.encode()) <= config.TOOL_MAX_OUTPUT_BYTES
    assert data["summary"]["packets"] == analysis.summary.packets
    assert len(data["issues"]) == len(analysis.issues)
    assert len(data["tcp_conversations"]) > 10
    assert data["rows_shown"]["tcp_conversations"].endswith("of 200")


# ---- the web app sends the whole analysis back ------------------------------------------
def test_report_accepts_the_analysis_of_a_big_capture(client):
    analysis = make_analysis()
    conv = analysis.conversations.tcp[0]
    analysis.conversations.tcp = [conv.model_copy(update={"stream_id": i}) for i in range(9000)]
    body = json.dumps({"analysis": analysis.model_dump()})
    assert len(body) > 4 * 1024 * 1024
    response = client.post("/report", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 200 and response.content[:4] == b"%PDF"


def test_early_rejections_speak_the_language_of_the_web(client, monkeypatch):
    headers = {"Accept-Language": "en", "Content-Length": str(100 * 1024 * 1024)}
    response = client.post("/report", content=b"x", headers=headers)
    assert response.status_code == 413 and "too large" in response.json()["detail"]
    monkeypatch.setattr(config, "IP_MAX_REQUESTS_PER_MINUTE", 1)
    client.get("/health")
    response = client.get("/health", headers={"Accept-Language": "en"})
    assert response.status_code == 429 and "Too many requests" in response.json()["detail"]


# ---- one finding per server ------------------------------------------------------------
def test_dead_dns_server_is_one_finding():
    query = lambda i, server: SimpleNamespace(  # noqa: E731
        ts=1.0, name="h%d.example" % (i % 40), server=server, client="10.0.0.%d" % (i % 3 + 1))
    pending = {("s", str(i)): [query(i, "10.0.0.53")] for i in range(3000)}
    pending[("s", "other")] = [query(1, "10.0.0.54")]
    issues = dns_problems.detect(SimpleNamespace(dns_pending=pending, dns_answered=[]))
    assert [i.type for i in issues] == ["dns_unanswered"] * 2
    assert issues[0].evidence["count"] == 3000 and len(issues[0].evidence["query_names"]) == 10
    assert "(3000)" in issues[0].title and "10.0.0.53" in issues[0].title_en
    assert issues[1].evidence["query_name"] == "h1.example"


def test_slow_dns_server_is_one_finding():
    answered = [SimpleNamespace(name="a", server="10.0.0.53", client="10.0.0.1", latency_s=s, status="ok")
                for s in (0.6, 1.0, 0.01)]
    (issue,) = dns_problems.detect(SimpleNamespace(dns_pending={}, dns_answered=answered))
    assert issue.evidence["count"] == 2 and issue.evidence["latency_ms"] == 1000.0
    assert "800 ms de media" in issue.detail


def test_slow_handshakes_to_one_server_are_one_finding():
    convs = {i: SimpleNamespace(stream_id=i, src="10.0.0.1", src_port=5000 + i, dst="10.0.0.2",
                                dst_port=443, syn_ts=1.0, synack_ts=1.0 + rtt)
             for i, rtt in enumerate((0.6, 1.0, 0.01))}
    (issue,) = tcp_handshake.detect(SimpleNamespace(tcp_convs=convs))
    assert issue.evidence["stream_ids"] == [0, 1] and issue.evidence["handshake_rtt_ms"] == 1000.0


# ---- AI ------------------------------------------------------------------------------------
def test_demo_filter_uses_commas():
    issue = Issue(id="x", type="tcp_resets", severity="info", title="", detail="",
                  evidence={"stream_ids": [1, 4]})
    assert evidence_filter(issue) == "tcp.stream in {1, 4}"  # tshark 4.x rejects spaces


def test_empty_anthropic_account_is_explained():
    anthropic = pytest.importorskip("anthropic")
    import httpx

    response = httpx.Response(400, request=httpx.Request("POST", "https://api.anthropic.com/v1/messages"))
    error = map_api_error(anthropic.BadRequestError(
        "Your credit balance is too low to access the Anthropic API.", response=response, body=None))
    assert isinstance(error, AIServiceError) and error.status_code == 402
    assert "saldo" in str(error)


def test_question_stopped_halfway_is_charged(monkeypatch):
    import threading

    monkeypatch.setattr(llm_budget, "_eur_per_principal", {})
    cancel = threading.Event()

    class Stream:
        current_message_snapshot = SimpleNamespace(
            model="claude-opus-5-5",
            usage=SimpleNamespace(input_tokens=1_000_000, output_tokens=0,
                                  cache_read_input_tokens=0, cache_creation_input_tokens=0))

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        @property
        def text_stream(self):
            yield "a"
            cancel.set()
            yield "b"

    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(stream=lambda **_: Stream())))
    session = SimpleNamespace(
        id="s", principal_id="halfway", messages=[], last_question_at=None,
        usage=SimpleNamespace(input_tokens=0, output_tokens=0, questions=0))
    with pytest.raises(runner.TurnCancelled):
        runner.run_turn(session, "hola", "es", "tshark", lambda e: None, client=client, cancel=cancel)
    assert llm_budget.spent_eur("halfway") > 0
