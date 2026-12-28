"""With packet content off, no display filter may answer questions about it.

A filter tells the model which packets match, so any accepted comparison
against raw bytes confirms a guess, and a length or a "<" narrows it down."""
from __future__ import annotations

import json

import pytest

from app.agent.fields import check_filter, redact_content_history
from app.agent.tools import ToolContext, filter_packets, statistics
from app.agent.tshark_run import ToolError, validate_filter
from app.analysis import analyze_pcap
from app.sessions import SessionStore
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, tcp, udp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

# Each one is true for the UDP packet below, or would be on another capture.
PROBES = [
    # The raw bytes of a protocol, on either side of any comparison.
    "data == 50:41:53:53",
    "50:41:53:53 == data",
    '"PASS" == data',
    "50:41:53:52 < data",
    "50:41:53:53 eq data",
    "udp.port == 40004 && 50:41:53:53 <= data",
    "udp.length == 12 == data",
    "tcp.len == ftp",
    "data in {50:41:53:53}",
    "udp.port in {data}",
    "udp.port in {1..data}",
    # Word operators and quantifiers.
    "50:41:53:53 any_eq data",
    "data any_eq 50:41:53:53",
    "data all_eq 50:41:53:53",
    "data any_ne 50:41:53:53",
    "any data == 50:41:53:53",
    "all 50:41:53:53 == data",
    # Its length or number of occurrences.
    "len(data) > 2",
    "len( data ) > 2",
    "tcp.len == len(ftp)",
    "count(data) == 1",
    "max(data) == 50:41:53:53",
    "max(udp.length, len(data)) == 4",
    "{len(data) + 1} > 3",
    "udp.length - len(data) == 8",
    # Decorations around the name.
    ".data == 50:41:53:53",
    ".data.data == 50:41:53:53",
    ".data.data",
    ".http.authorization",
    ".tcp.payload",
    "data#1 == 50:41:53:53",
    "data.data#1 == 50:41:53:53",
    "@data == 50:41:53:53",
    "@http.host == 68:6f",
    "{data} == 50:41:53:53",
    "(data) == 50:41:53:53",
    "data & 50:41:53:53",
    "data[0] == 50",
    "data[0:2] == 50:41",
    # Names that begin with a digit, or are hex digits only.
    "9p == 41",
    "9p.version == \"x\"",
    "6lowpan.pattern == 41",
    "2dparityfec == 41",
    "fc == 41",
    "41 == fc",
    "_ws.expert == 41",
    # Macros and field references hide what is compared.
    "$data == 50:41:53:53",
    "${data.data} == 50:41",
    "http.host == ${data.data}",
    "$some_macro(ip.src)",
    # Quotes that try to hide the comparison.
    "\"\\\"\" == data || http.host == \"\\\"\"",
    "http.host == '\"' || 50:41:53:53 == data || http.host == '\"'",
    "http.host == '\\\"' || 50:41:53:53 == data",
    "r\"\\\\\" == data",
    # Tunnel fields that carry credentials, identities, keys or payload.
    'isakmp.cfg.attr.xauth.user_password == "hunter2"',
    'ike.cfg.attr.xauth.user_password == "hunter2"',
    'isakmp.cfg.attr.xauth.user_name == "alice"',
    'isakmp.id.data.user_fqdn == "alice@example.com"',
    "isakmp.key_exchange.data == 00:01",
    "isakmp.new_field == 1",
    'l2tp.avp.proxy_authen_name == "alice"',
    "l2tp.avp.chap_challenge_response == 00:01",
    "esp.decrypted_data == 00:01",
    "openvpn.data == 00:01",
    "teredo.auth.value == 00:01",
    'wg.static == "x"',
]

# What the assistant really uses, and the rest of the syntax on header fields.
HEADER_FILTERS = [
    "",
    "tcp",
    "data",  # only says that there is a payload, like tcp.len > 0
    "(tcp || udp) && !icmp",
    "not arp and not (dns or mdns)",
    "!!tcp",
    "tcp xor udp",
    "tcp ^^ udp",
    "tcp.stream eq 0",
    ".tcp.port == 21",
    "21 == tcp.port",
    "tcp.srcport == tcp.dstport",
    "ip.addr == 10.0.0.0/24",
    "ip.src == 10.0.0.1 && ip.dst != 10.0.0.2",
    "ipv6.addr == fe80::1 || ipv6.addr == 2001:db8::/32 || ipv6.addr == ::1",
    "eth.addr == 02:00:00:00:00:01",
    "eth.addr == 02-00-00-00-00-01",
    "eth.addr == 0200.0000.0001",
    "tcp.port in {20..30, 80, 443}",
    "ip.src in {10.0.0.1..10.0.0.5}",
    "tcp.port not in {20, 21}",
    'http.request.method in {"GET", "POST"}',
    'upper(http.host) == "INTRANET"',
    "len(http.host) > 3",
    "count(ip.addr) == 2",
    "max(tcp.srcport, tcp.dstport) > 1024",
    "abs(tcp.len - 5) > 1",
    "{tcp.len + 1} * 2 > 5",
    "tcp.flags & 0x02",
    "tcp.flags.syn == 1 && tcp.flags.ack == 0",
    "tcp.flags.syn == True",
    "any tcp.port == 21",
    "all tcp.port > 20",
    "ip.src#1 == 10.0.0.1",
    "frame.time_epoch > 1.5",
    'frame.time >= "2020-01-01 00:00:00"',
    "tcp.time_delta > 0.5",
    "icmp.code == -1 || tcp.len > -1",
    # Words the check looks for elsewhere are harmless inside a quoted value.
    'http.host == "data == 50:41 contains [x]"',
    "esp.spi == 0x12345678 && esp.sequence > 5",
    "gre.key == 1 || vxlan.vni == 100",
    "wg.type == 1 || openvpn.opcode == 7",
    "l2tp.tunnel == 1 && l2tp.avp.message_type == 1",
    "teredo.orig.port == 3544",
    "isakmp.notify.msgtype == 14",
    "isakmp.ispi == 00:11:22:33:44:55:66:77",
    "isakmp.ike.attr.encryption_algorithm == 7",
    "isakmp.id.data.ipv4_addr == 10.0.0.1",
]


@pytest.mark.parametrize("probe", PROBES)
def test_a_filter_cannot_ask_about_content(probe):
    assert check_filter(probe, False)
    assert check_filter(probe, True) is None


@pytest.mark.parametrize("flt", HEADER_FILTERS)
def test_header_filters_still_work(flt):
    assert check_filter(flt, False) is None


def test_unquoted_text_is_refused_with_the_way_to_write_it():
    # tshark reads a bare word as a protocol when one has that name.
    assert 'quotes' in check_filter("http.request.method == GET", False)
    assert check_filter('http.request.method == "GET"', False) is None


def test_a_filter_the_check_cannot_read_is_refused():
    for flt in ("tcp.port ==", "(tcp", "tcp)", "tcp.port == 1 2", "tcp \u2028 udp", 'http.host == "x',
                "tcp.port in {", "tcp.port in 21", "len(", "unknown_function(tcp.len) == 1", "&&"):
        assert check_filter(flt, False), flt


def test_deep_nesting_does_not_exhaust_the_stack():
    assert check_filter("(" * 5000 + "tcp" + ")" * 5000, False)
    assert check_filter("!" * 5000 + "tcp", False) is None


def test_results_of_a_probe_are_dropped_when_the_switch_goes_off():
    history = [
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "filter_packets",
                                           "input": {"display_filter": "50:41:53:53 == data",
                                                     "fields": ["frame.number"]}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "frame 4"}]},
    ]
    assert "frame 4" not in json.dumps(redact_content_history(history))


@pytest.fixture
def ctx(tmp_path):
    tshark = find_tshark()
    pcap = tmp_path / "secret.pcap"

    def frame(payload: bytes) -> bytes:
        return MAC_B + MAC_A + b"\x08\x00" + payload

    write_pcap(str(pcap), [
        (1.0, frame(tcp("10.0.0.1", "10.0.0.2", 40001, 21, 1, 1, 0x18, payload=b"PASS Sup3rSecret\r\n"))),
        (2.0, frame(udp("10.0.0.1", "10.0.0.2", 40003, 40004, b"PASS"))),
    ])
    analysis = analyze_pcap(tshark_path=tshark, pcap_path=str(pcap),
                            original_filename="secret.pcap", size_bytes=pcap.stat().st_size)
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(pcap), "secret.pcap", analysis)
    with store.decrypted_pcap(session) as path:
        yield ToolContext(session=session, pcap_path=path, tshark_path=tshark)


@needs_tshark
@pytest.mark.parametrize("probe", ["50:41:53:53 == data", "len(data) == 4"])
def test_the_tools_refuse_a_probe_that_tshark_would_answer(ctx, probe):
    ctx.session.content_allowed = True
    assert filter_packets(ctx, probe, ["frame.number"]).content["rows"] == [{"frame": 2}]
    ctx.session.content_allowed = False
    for result in (filter_packets(ctx, probe, ["frame.number"]),
                   statistics(ctx, "io_per_interval", display_filter=probe),
                   statistics(ctx, "conversations_udp", display_filter=probe)):
        assert result.is_error and result.content["error"] == "filter_not_allowed"


@needs_tshark
def test_a_refused_filter_never_runs_on_the_capture(ctx, monkeypatch):
    paths = []

    def spy(path, flt):
        paths.append(path)
        validate_filter(path, flt)

    monkeypatch.setattr("app.agent.tools.validate_filter", spy)
    assert filter_packets(ctx, "len(data) == 4", ["frame.number"]).content["error"] == "filter_not_allowed"
    assert paths and ctx.pcap_path not in paths
    # A typo is not something the user can allow.
    assert filter_packets(ctx, "len(data) ==== 4", ["frame.number"]).content["error"] == "invalid_filter"


@needs_tshark
def test_a_quoted_comma_cannot_smuggle_a_second_io_filter(ctx):
    # tshark 4.2 splits the io,stat argument at every comma, finds an open quote
    # and gives up; since 4.6 it reads one filter, a host name nobody sent.
    # Either way "len(data) == 4", true for one packet, gets no answer.
    result = statistics(ctx, "io_per_interval", display_filter='http.host == "a,len(data) == 4,b"')
    assert result.is_error or sum(row["frames"] for row in result.content["rows"]) == 0


@needs_tshark
def test_the_header_filters_are_real_filters(ctx):
    # Guards this list against filters that tshark itself would refuse.
    refused = []
    for flt in HEADER_FILTERS[1:]:
        try:
            validate_filter(ctx.pcap_path, flt)
        except ToolError as exc:
            refused.append((flt, str(exc)))
    assert not refused
