"""What the AI can read with "allow packet content" OFF: no cleartext logins
through the Info column and no URL query strings (they often carry tokens)."""
from __future__ import annotations

import json

import pytest

from app.agent.fields import check_fields, strip_query
from app.agent.tools import ToolContext, capture_overview, filter_packets
from app.analysis import analyze_pcap
from app.sessions import SessionStore
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, tcp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
SECRETS = ("Sup3rSecret", "imap-pass-42", "tok-9f8e7d")


def _frame(payload: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + payload


def _packets():
    return [
        (1.0, _frame(tcp(CLIENT, SERVER, 40001, 21, 1, 1, 0x18, payload=b"PASS Sup3rSecret\r\n"))),
        (2.0, _frame(tcp(CLIENT, SERVER, 40002, 143, 1, 1, 0x18,
                         payload=b"a1 LOGIN alice imap-pass-42\r\n"))),
        (3.0, _frame(tcp(CLIENT, SERVER, 40003, 80, 1, 1, 0x18,
                         payload=b"GET /reset?token=tok-9f8e7d HTTP/1.1\r\nHost: intranet\r\n\r\n"))),
    ]


@pytest.fixture
def ctx(tmp_path):
    tshark = find_tshark()
    pcap = tmp_path / "secrets.pcap"
    write_pcap(str(pcap), _packets())
    analysis = analyze_pcap(tshark_path=tshark, pcap_path=str(pcap),
                            original_filename="secrets.pcap", size_bytes=pcap.stat().st_size)
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(pcap), "secrets.pcap", analysis)
    with store.decrypted_pcap(session) as path:
        yield ToolContext(session=session, pcap_path=path, tshark_path=tshark)


def _dump(result) -> str:
    return json.dumps(result.content)


def test_strip_query_keeps_the_path():
    assert strip_query("/reset?token=abc") == "/reset?[query hidden]"
    assert strip_query("http://intranet/a/b?x=1&y=2") == "http://intranet/a/b?[query hidden]"
    assert strip_query("/plain/path") == "/plain/path"
    assert strip_query("GET /reset?token=abc HTTP/1.1") == "GET /reset?[query hidden] HTTP/1.1"


def test_query_parameter_fields_need_the_content_switch():
    assert check_fields(["http.request.uri.query", "http.request.uri.query.parameter"], False) == [
        "http.request.uri.query", "http.request.uri.query.parameter"]
    assert check_fields(["http.request.uri.query"], True) == []


@needs_tshark
def test_info_column_hides_cleartext_logins_without_the_switch(ctx):
    r = filter_packets(ctx, "tcp", ["_ws.col.info", "http.request.uri", "http.request.full_uri"])
    assert not r.is_error
    text = _dump(r)
    for secret in SECRETS:
        assert secret not in text, secret
    assert "[hidden" in text
    assert "/reset" in text  # the path stays useful for troubleshooting
    assert "frame.protocols" not in r.content["fields"]  # helper field is not leaked


@needs_tshark
def test_content_switch_shows_everything(ctx):
    ctx.session.content_allowed = True
    text = _dump(filter_packets(ctx, "tcp", ["_ws.col.info", "http.request.uri"]))
    assert "Sup3rSecret" in text and "tok-9f8e7d" in text


@needs_tshark
def test_capture_overview_strips_url_queries_without_the_switch(ctx):
    text = _dump(capture_overview(ctx))
    assert "tok-9f8e7d" not in text and "/reset" in text
    ctx.session.content_allowed = True
    assert "tok-9f8e7d" in _dump(capture_overview(ctx))


# --- display filters cannot be used as an oracle with the switch off ----------

from app.agent.fields import check_filter  # noqa: E402
from app.agent.tools import statistics  # noqa: E402

PROBES = [
    'tcp.payload contains "Sup3r"',
    'frame contains "PASS"',
    'frame matches "(?i)pass"',
    "frame[54:4] == 50:41:53:53",
    'data.data contains 41',
    'ftp.request.arg == "Sup3rSecret"',
    'http.request.uri == "/reset?token=tok-9f8e7d"',
    'http.request.full_uri contains "token"',
    '_ws.col.info contains "PASS"',
    'tcp.port == 21 && frame ~ "PASS"',
    'len(http.authorization) > 5',
]
SAFE = [
    "tcp.port == 21",
    "ip.addr == 10.0.0.2 && tcp.flags.syn == 1",
    'dns.qry.name == "intranet"',
    'http.host == "intranet"',
    "tcp.analysis.retransmission || icmp",
    "!(udp.port == 53) and tcp.len > 0",
    "isakmp.exchangetype == 34",
    "ike.exchangetype == 34 && ike.flag_r == 0",  # Wireshark 5.0 name
]


def test_check_filter_rejects_content_probes_without_the_switch():
    for probe in PROBES:
        assert check_filter(probe, False), probe
        assert check_filter(probe, True) is None, probe
    for safe in SAFE:
        assert check_filter(safe, False) is None, safe


@needs_tshark
def test_filter_packets_cannot_probe_content_when_switch_off(ctx):
    r = filter_packets(ctx, 'tcp.payload contains "Sup3r"', ["frame.number"])
    assert r.is_error and r.content["error"] == "filter_not_allowed"
    ok = filter_packets(ctx, "tcp.port == 21", ["frame.number"])
    assert not ok.is_error and ok.content["returned"] == 1
    ctx.session.content_allowed = True
    assert not filter_packets(ctx, 'tcp.payload contains "Sup3r"', ["frame.number"]).is_error


@needs_tshark
def test_statistics_filter_cannot_probe_content_when_switch_off(ctx):
    r = statistics(ctx, "io_per_interval", display_filter='frame contains "Sup3r"')
    assert r.is_error and r.content["error"] == "filter_not_allowed"
    assert not statistics(ctx, "io_per_interval", display_filter="tcp").is_error


# --- turning the switch off removes content the AI already saw ----------------

from app.agent.fields import redact_content_history  # noqa: E402


def _turn(tool_name, tool_input, text):
    return [
        {"role": "assistant", "content": [
            {"type": "text", "text": "mirando"},
            {"type": "tool_use", "id": "t1", "name": tool_name, "input": tool_input}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": text, "is_error": False}]},
    ]


def test_redact_history_removes_follow_stream_and_content_fields():
    history = (
        [{"role": "user", "content": "investiga"}]
        + _turn("follow_stream", {"stream_id": 0}, "PASS Sup3rSecret")
    )
    history += [dict(m) for m in _turn("filter_packets", {"display_filter": "tcp", "fields": ["tcp.payload"]},
                                       "50415353")]
    history[-2]["content"][1]["id"] = history[-1]["content"][0]["tool_use_id"] = "t2"
    history += [dict(m) for m in _turn("filter_packets", {"display_filter": "tcp", "fields": ["ip.src"]},
                                       "10.0.0.1")]
    history[-2]["content"][1]["id"] = history[-1]["content"][0]["tool_use_id"] = "t3"

    cleaned = redact_content_history(history)
    text = json.dumps(cleaned)
    assert "Sup3rSecret" not in text and "50415353" not in text
    assert "10.0.0.1" in text  # metadata results stay
    assert "Sup3rSecret" in json.dumps(history)  # the input list is not modified


def test_patch_switch_off_redacts_history_and_waits_for_running_turn(ctx):
    from fastapi.testclient import TestClient

    from app import config
    from app.main import app
    from app.sessions import session_store

    session = ctx.session
    session.content_allowed = True
    session.messages = [{"role": "user", "content": "x"}] + _turn("follow_stream", {"stream_id": 0}, "PASS Sup3rSecret")
    original = (session_store.get, config.API_TOKENS)
    session_store.get = lambda sid, tenant: session if sid == session.id else None
    config.API_TOKENS = ["tok"]
    try:
        with TestClient(app, headers={"Authorization": "Bearer tok"}) as client:
            assert session.lock.acquire(blocking=False)
            try:  # a turn is running: switching off must wait, the history would come back
                assert client.patch("/sessions/%s" % session.id, json={"content_allowed": False}).status_code == 409
            finally:
                session.lock.release()
            r = client.patch("/sessions/%s" % session.id, json={"content_allowed": False})
            assert r.status_code == 200 and r.json()["content_allowed"] is False
    finally:
        session_store.get, config.API_TOKENS = original
    assert "Sup3rSecret" not in json.dumps(session.messages)


# --- Info column by allowlist of protocols --------------------------------------

from app.agent.fields import INFO_PROTOCOLS, info_protocol  # noqa: E402
from app.agent.tools import _redact_value  # noqa: E402


def _info(chain: str, value: str) -> str:
    return _redact_value("_ws.col.info", value, chain.split(":"))


def test_info_column_is_shown_only_for_allowlisted_protocols():
    # Allowed: the Info line comes from TCP even when a payload layer follows.
    assert _info("eth:ethertype:ip:tcp:data", "443 → 50000 [PSH, ACK] Len=10") == "443 → 50000 [PSH, ACK] Len=10"
    assert _info("eth:ethertype:ip:tcp:http:json", "POST /api?k=v HTTP/1.1") == "POST /api?[query hidden] HTTP/1.1"
    # Not in the list: file names, distinguished names, log text, new dissectors.
    for chain, value in (
        ("eth:ethertype:ip:tcp:nbss:smb2", "Create Request File: payroll-2026.xlsx"),
        ("eth:ethertype:ip:tcp:ldap", 'bindRequest(1) "CN=Alice,OU=HR" simple'),
        ("eth:ethertype:ip:udp:syslog", "USER.NOTICE: app: password=hunter2"),
        ("eth:ethertype:ip:tcp:somenewproto", "whatever it prints"),
    ):
        shown = _info(chain, value)
        assert value not in shown and shown.startswith("[hidden: "), chain
        assert info_protocol(chain.split(":")).upper() in shown
    # Login protocols keep their specific message.
    assert _info("eth:ethertype:ip:tcp:ftp", "Request: PASS x") == \
        "[hidden: FTP command; enable packet content to see it]"
    assert _info("eth:ethertype:ip:tcp:ldap", "") == ""
    assert "smb2" not in INFO_PROTOCOLS and "tcp" in INFO_PROTOCOLS


def test_info_protocol_skips_payload_and_pseudo_layers():
    assert info_protocol(["eth", "ethertype", "ip", "tcp", "data"]) == "tcp"
    assert info_protocol(["eth", "ethertype", "ip", "udp", "dns", "_ws.malformed"]) == "dns"
    assert info_protocol(["data"]) == ""


@needs_tshark
def test_syslog_text_stays_out_of_the_info_column(tmp_path):
    from tests.pcap_builder import udp

    pcap = tmp_path / "syslog.pcap"
    message = b"<13>Dec 20 10:00:00 host app: password=syslog-secret-7"
    write_pcap(str(pcap), [(1.0, _frame(udp(CLIENT, SERVER, 40000, 514, message)))])
    tshark = find_tshark()
    analysis = analyze_pcap(tshark_path=tshark, pcap_path=str(pcap),
                            original_filename="syslog.pcap", size_bytes=pcap.stat().st_size)
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(pcap), "syslog.pcap", analysis)
    with store.decrypted_pcap(session) as path:
        ctx = ToolContext(session=session, pcap_path=path, tshark_path=tshark)
        text = _dump(filter_packets(ctx, "udp", ["_ws.col.info"]))
        assert "syslog-secret-7" not in text and "[hidden: SYSLOG details" in text
        ctx.session.content_allowed = True
        assert "syslog-secret-7" in _dump(filter_packets(ctx, "udp", ["_ws.col.info"]))


def test_frame_fields_are_allowed_one_by_one():
    allowed = ["frame.number", "frame.time_relative", "frame.time_delta_displayed", "frame.len",
               "frame.protocols", "frame.interface_name"]
    assert check_fields(allowed, False) == []
    # Under "frame." but not listed: custom block copies, interface descriptions,
    # coloring rules, TCP black box logs and whatever a new Wireshark adds.
    others = ["frame.cb_copy", "frame.interface_description", "frame.coloring_rule.string",
              "frame.bblog.srtt", "frame.process.name", "frame.something_new"]
    assert check_fields(others, False) == others
