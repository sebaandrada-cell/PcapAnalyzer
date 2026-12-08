"""Text that people or Wireshark itself store in a capture file is content.

Packet comments are free text (people paste notes, sometimes credentials), and
Wireshark 5.0 records which process sent each packet, with user name, executable
path and command line. With "allow packet content" off the AI must not read
either, whether through fields, display filters, expert info or columns.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from app.agent.fields import check_fields, check_filter, redact_content_history
from app.agent.tools import ToolContext, capture_overview, filter_packets, statistics
from app.analysis import analyze_pcap
from app.sessions import SessionStore
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, tcp, write_pcap

SECRET = "pw=Hunter2Secret"


def _editcap():
    tshark = find_tshark()
    if tshark:
        sibling = os.path.join(os.path.dirname(tshark), "editcap")
        if os.path.exists(sibling):
            return sibling
    return shutil.which("editcap")


needs_editcap = pytest.mark.skipif(find_tshark() is None or _editcap() is None,
                                   reason="tshark/editcap not installed")

PROCESS_FIELDS = [
    "frame.process", "frame.process.name", "frame.process.cmdline",
    "frame.process.path", "frame.process.user_name",
]


def test_process_and_comment_fields_need_the_content_switch():
    hidden = PROCESS_FIELDS + ["frame.comment", "frame.comment.expert", "frame.pcaplog.data",
                               "_ws.col.user_name", "_ws.col"]
    assert check_fields(hidden, False) == hidden
    assert check_fields(hidden, True) == []


def test_header_fields_and_columns_stay_available():
    fields = ["frame.time_relative", "frame.len", "frame.protocols", "_ws.col.info",
              "_ws.col.protocol", "_ws.col.def_src", "_ws.expert.message", "_ws.expert.severity"]
    assert check_fields(fields, False) == []


def test_filters_cannot_probe_process_or_comment_text():
    probes = [
        'frame.process.cmdline == "x"',
        'frame.process.name == "chrome"',
        'frame.comment == "x"',
        '_ws.expert.message == "x"',
        '_ws.col.user_name == "alice"',
    ]
    for probe in probes:
        assert check_filter(probe, False), probe
        assert check_filter(probe, True) is None, probe
    assert check_filter("_ws.expert.severity >= 4194304 && tcp", False) is None


@pytest.fixture
def ctx(tmp_path):
    tshark = find_tshark()
    plain = tmp_path / "plain.pcap"
    frame = MAC_B + MAC_A + b"\x08\x00" + tcp("10.0.0.1", "10.0.0.2", 40001, 443, 1, 1, 0x18, payload=b"x")
    write_pcap(str(plain), [(1.0, frame)])
    pcap = tmp_path / "commented.pcapng"
    subprocess.run([_editcap(), "-a", "1:user " + SECRET, str(plain), str(pcap)],
                   check=True, capture_output=True)
    analysis = analyze_pcap(tshark_path=tshark, pcap_path=str(pcap),
                            original_filename="commented.pcapng", size_bytes=pcap.stat().st_size)
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(pcap), "commented.pcapng", analysis)
    with store.decrypted_pcap(session) as path:
        yield ToolContext(session=session, pcap_path=path, tshark_path=tshark)


def _dump(result) -> str:
    return json.dumps(result.content)


@needs_editcap
def test_capture_overview_hides_packet_comments(ctx):
    text = _dump(capture_overview(ctx))
    assert SECRET not in text and "[hidden: packet comment" in text
    ctx.session.content_allowed = True
    assert SECRET in _dump(capture_overview(ctx))


@needs_editcap
def test_expert_statistics_hide_packet_comments(ctx):
    r = statistics(ctx, "expert")
    assert not r.is_error
    assert SECRET not in _dump(r) and "[hidden: packet comment" in _dump(r)
    ctx.session.content_allowed = True
    assert SECRET in _dump(statistics(ctx, "expert"))


@needs_editcap
def test_filter_packets_hides_comments_in_expert_messages(ctx):
    r = filter_packets(ctx, "tcp", ["_ws.expert.message", "ip.src"])
    assert not r.is_error
    text = _dump(r)
    assert SECRET not in text and "[hidden: packet comment" in text and "10.0.0.1" in text
    assert "frame.comment" not in r.content["fields"]  # helper field is not leaked
    ctx.session.content_allowed = True
    assert SECRET in _dump(filter_packets(ctx, "tcp", ["_ws.expert.message"]))


@needs_editcap
def test_filter_packets_refuses_the_comment_field(ctx):
    r = filter_packets(ctx, "tcp", ["frame.comment"])
    assert r.is_error and r.content["error"] == "fields_not_allowed"
    ctx.session.content_allowed = True
    assert SECRET in _dump(filter_packets(ctx, "tcp", ["frame.comment"]))


def _turn(tool_id, tool_name, tool_input, text):
    return [
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": tool_id, "name": tool_name, "input": tool_input}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": tool_id, "content": text, "is_error": False}]},
    ]


def test_switch_off_drops_results_that_showed_comments_or_processes():
    history = (
        [{"role": "user", "content": "investiga"}]
        + _turn("t1", "capture_overview", {}, SECRET)
        + _turn("t2", "statistics", {"kind": "expert"}, SECRET)
        + _turn("t3", "filter_packets", {"display_filter": "tcp", "fields": ["_ws.expert.message"]}, SECRET)
        + _turn("t4", "filter_packets", {"display_filter": "tcp", "fields": ["frame.process.cmdline"]}, SECRET)
        + _turn("t5", "statistics", {"kind": "conversations_tcp"}, "10.0.0.1")
    )
    text = json.dumps(redact_content_history(history))
    assert SECRET not in text
    assert "10.0.0.1" in text  # results without content stay
