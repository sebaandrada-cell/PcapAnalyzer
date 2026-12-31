"""Unanswered requests, refusals, storms and microbursts (analysis/requests.py, bursts.py)."""
from __future__ import annotations

import struct
from typing import List

import pytest

from app import config
from app.analysis.bursts import BurstState, Slice, burst_loss
from app.analysis.engine import analyze_pcap
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests import scenarios as s

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")
C, S, T0 = s.C, s.S, s.T0


@pytest.fixture
def analyze(tmp_path):
    def run(packets, issue_type: str) -> list:
        path = tmp_path / "x.pcap"
        b.write_pcap(str(path), sorted(packets, key=lambda p: p[0]))
        result = analyze_pcap(TSHARK, str(path), "x.pcap", path.stat().st_size)
        return [i for i in result.issues if i.type == issue_type]
    return run


# --- ping --------------------------------------------------------------------

@needs_tshark
def test_ping_loss_numbers(analyze):
    issue = analyze(s.ping_loss(), "ping_loss")[0]
    assert (issue.evidence["sent"], issue.evidence["lost"]) == (59, 23)  # one was still in flight
    assert issue.evidence["longest_run"] == 1
    assert issue.evidence["median_rtt_ms"] == pytest.approx(30, abs=1)
    assert issue.severity == "critical"


@needs_tshark
def test_pings_still_in_flight_are_not_lost(analyze):
    # Only the last two have no reply: the capture stopped first.
    assert not analyze(s._pings(lambda k: k >= 58), "ping_loss")


@needs_tshark
def test_a_traceroute_is_not_loss(analyze):
    packets = []
    for k, (ts, frame) in enumerate(s._pings(lambda k: k < 50)):
        if frame[6:12] == b.MAC_A:
            frame = frame[:22] + bytes([1 + k // 3]) + frame[23:]
        packets.append((ts, frame))
    assert not analyze(packets, "ping_loss")


@needs_tshark
def test_silent_target_that_is_alive_is_only_information(analyze):
    silent = s._pings(lambda k: True)
    issue = analyze(silent, "ping_unanswered")[0]
    assert issue.severity == "warning" and issue.evidence["seen_alive"] is False
    other = s.Conv(50000, 443, T0)
    issue = analyze(silent + other.packets, "ping_unanswered")[0]
    assert issue.severity == "info" and issue.evidence["seen_alive"] is True


@needs_tshark
def test_tunnelled_ping_names_the_inner_hosts(analyze):
    packets = []
    for ts, frame in s._pings(lambda k: k % 2 == 1):
        up = frame[6:12] == b.MAC_A
        outer = ("192.0.2.1", "192.0.2.2") if up else ("192.0.2.2", "192.0.2.1")
        packets.append((ts, s.eth(b.ipv4(*outer, 47, b"\x00\x00\x08\x00" + frame[14:], 9), up)))
    evidence = analyze(packets, "ping_loss")[0].evidence
    assert (evidence["client"], evidence["server"]) == (C, S)


# --- SNMP --------------------------------------------------------------------

@needs_tshark
def test_snmp_never_shows_the_community(analyze):
    issue = analyze(s.snmp_unanswered(), "snmp_unanswered")[0]
    assert issue.evidence["servers"] == [S] and issue.evidence["requests"] == 12
    assert "community" not in str(issue.evidence)


@needs_tshark
def test_answered_snmp_is_quiet(analyze):
    packets = s.snmp_unanswered()
    reply = bytes.fromhex("302602010104017aa21e0201010201000201003013301106082b060102010103000500")
    reply = b"\x30" + bytes([len(reply) - 2]) + reply[2:]
    packets.append((T0 + 1, s.eth(b.udp(S, C, 161, 40000, reply, 77), False)))
    assert not analyze(packets, "snmp_unanswered")


# --- DHCPv6 ------------------------------------------------------------------

@needs_tshark
def test_dhcpv6_only_matters_when_the_network_asks_for_it(analyze):
    asked = analyze(s.dhcpv6_unanswered(), "dhcpv6_no_response")[0]
    assert asked.severity == "warning" and asked.evidence["routers_managed"]
    alone = analyze(s.dhcpv6_unanswered(managed=False), "dhcpv6_no_response")[0]
    assert alone.severity == "info"


# --- BGP ---------------------------------------------------------------------

def _bgp(kind: int, body: bytes = b"") -> bytes:
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def _bgp_sessions(count: int, *last: bytes) -> list:
    packets = []
    for i in range(count):
        conv = s.Conv(50300 + i, 179, T0 + i * 60)
        conv.up(_bgp(1, struct.pack("!BHH4sB", 4, 65001, 90, b"\1" * 4, 0)), 0.01)
        for message in last:
            conv.down(message, 0.02)
        packets += conv.packets
    return packets


@needs_tshark
@pytest.mark.parametrize("code, subcode, severity, text", [
    (2, 2, "critical", "AS incorrecto"), (4, 0, "critical", "hold timer"),
    (6, 1, "critical", "prefijos"), (6, 2, "warning", "administrador"), (6, 99, "critical", "cierra")])
def test_bgp_reason(analyze, code, subcode, severity, text):
    issue = analyze(_bgp_sessions(1, _bgp(3, bytes([code, subcode]))), "bgp_session_down")[0]
    assert issue.severity == severity and text in issue.title
    assert (issue.evidence["code"], issue.evidence["subcode"]) == (code, subcode)
    assert issue.evidence["notified_by"] == S


@needs_tshark
def test_bgp_collision_and_single_start_are_normal(analyze):
    assert not analyze(_bgp_sessions(2, _bgp(3, bytes([6, 7]))), "bgp_session_down")
    assert not analyze(_bgp_sessions(1, _bgp(4)), "bgp_session_down")


@needs_tshark
def test_bgp_that_keeps_restarting_without_a_reason(analyze):
    issue = analyze(_bgp_sessions(3, _bgp(4)), "bgp_session_down")[0]
    assert issue.evidence["sessions"] == 3 and "code" not in issue.evidence


# --- SMTP --------------------------------------------------------------------

def _mail(*replies: tuple) -> List[tuple]:
    conv = s.Conv(50500, 25, T0)
    conv.down(b"220 mail ESMTP\r\n", 0.02)
    for command, reply in replies:
        conv.up(command + b"\r\n", 0.01)
        conv.down(reply + b"\r\n", 0.02)
    return conv.packets


@needs_tshark
def test_smtp_reason_without_addresses(analyze):
    packets = _mail((b"MAIL FROM:<ana@example.com>", b"250 OK"),
                    (b"RCPT TO:<bob@example.net>", b"550 5.7.1 <bob@example.net>: Relay access denied"))
    issue = analyze(packets, "smtp_rejected")[0]
    assert issue.severity == "warning"  # one refused relay is enough
    assert issue.evidence["reasons"] == [{"code": 550, "enhanced": "5.7.1", "command": "RCPT", "count": 1}]
    everything = issue.model_dump_json()
    assert "example" not in everything and "denied" not in everything


@needs_tshark
def test_one_unknown_mailbox_or_a_greylist_is_information(analyze):
    for reply in (b"550 5.1.1 User unknown", b"451 4.7.1 Greylisted, try again"):
        issue = analyze(_mail((b"RCPT TO:<b@example.net>", reply)), "smtp_rejected")[0]
        assert issue.severity == "info"


@needs_tshark
def test_server_without_ehlo_is_not_a_rejection(analyze):
    assert not analyze(_mail((b"EHLO pc", b"502 Command not implemented"), (b"HELO pc", b"250 hi")), "smtp_rejected")


# --- SQL ---------------------------------------------------------------------

def _postgres(sqlstate: bytes, count: int = 1) -> list:
    packets = []
    for i in range(count):
        conv = s.Conv(50600 + i, 5432, T0 + i)
        start = b"user\0zoraida\0database\0ventas\0\0"
        conv.up(struct.pack("!II", 8 + len(start), 196608) + start, 0.01)
        body = b"SFATAL\0VFATAL\0C" + sqlstate + b"\0Mpassword authentication failed for user \"zoraida\"\0\0"
        conv.down(b"E" + struct.pack("!I", 4 + len(body)) + body, 0.02)
        packets += conv.packets
    return packets


@needs_tshark
def test_sql_login_keeps_only_the_code(analyze):
    issue = analyze(_postgres(b"28P01", 2), "sql_login_failed")[0]
    assert issue.evidence["codes"] == [{"code": "28P01", "count": 2}]
    assert issue.evidence["engine"] == "PostgreSQL" and "zoraida" not in issue.model_dump_json()


@needs_tshark
def test_sql_server_trouble_and_ordinary_errors(analyze):
    assert analyze(_postgres(b"53300"), "sql_errors")[0].severity == "warning"
    assert not analyze(_postgres(b"42601"), "sql_errors")  # one syntax error is nobody's fault
    assert analyze(_postgres(b"42601", config.SQL_OTHER_ERRORS_MIN), "sql_errors")[0].severity == "info"


# --- storms and microbursts --------------------------------------------------

@needs_tshark
def test_storm_tells_a_loop_from_a_noisy_host(analyze):
    loop = analyze(s.broadcast_storm(), "broadcast_storm")[0]
    assert loop.severity == "critical" and loop.evidence["repeated_pct"] > 90
    noisy = [(T0 + k * 0.001, b.MAC_BCAST + b.MAC_A + b"\x08\x00"
              + b.udp(C, "10.0.0.255", 137, 5555, b"y" * 60, k + 1)) for k in range(3000)]
    host = analyze(noisy, "broadcast_storm")[0]
    assert host.severity == "warning" and host.evidence["repeated_pct"] == 0


def _load(calm_loss: int = 0, near_loss: int = 10, calm: int = 100) -> BurstState:
    state = BurstState()
    for n in range(calm):
        state.slices[n] = Slice(bytes=1000, peak=1000, tcp_data=True, loss=n < calm_loss)
    for i in range(10):
        state.slices[1000 + i * 10] = Slice(bytes=500_000, peak=500_000, tcp_data=True, loss=i < near_loss)
    return state


def test_burst_loss_needs_a_contrast():
    found = burst_loss(_load(), 200.0)
    assert (found.bursts, found.near_loss, found.calm_loss) == (10, 10, 0)
    assert found.peak_mbps == pytest.approx(400)
    assert burst_loss(_load(near_loss=2), 200.0) is None  # too few to tell
    assert burst_loss(_load(calm_loss=60), 200.0) is None  # it loses packets all the time
    assert burst_loss(_load(calm=5), 200.0) is None  # nothing to compare with


# --- how the SQL Server login was attempted -----------------------------------

@needs_tshark
def test_sql_server_login_method_comes_from_the_capture(analyze):
    sql = analyze(s.sql_login_failed(), "sql_login_failed")[0]
    assert sql.evidence["login_method"] == "sql"
    assert "usuario y contraseña de SQL Server" in sql.detail and "SQL Server user and password" in sql.detail_en
    windows = analyze(s.sql_login_failed(integrated=True), "sql_login_failed")[0]
    assert windows.evidence["login_method"] == "windows"
    assert "Windows" in windows.detail and "Windows" in windows.detail_en
    for issue in (sql, windows):  # never the account, the workstation or the database
        text = str(issue.model_dump())
        assert not any(word in text for word in ("app'", "WS01", "ventas", "NTLMSSP"))


@needs_tshark
def test_sql_server_18456_does_not_claim_a_wrong_password(analyze):
    issue = analyze(s.sql_login_failed(), "sql_login_failed")[0]
    assert "contraseña incorrectos" not in issue.detail and "wrong user or password" not in issue.detail_en
    assert "no dice el motivo" in issue.detail and "does not tell the client why" in issue.detail_en


@needs_tshark
def test_sql_server_18452_is_about_windows_authentication(analyze):
    issue = analyze(s.sql_login_failed(integrated=True, code=18452), "sql_login_failed")[0]
    assert "Windows" in issue.detail and "contraseña incorrectos" not in issue.detail


@needs_tshark
def test_sql_login_method_unknown_when_the_login_is_not_in_the_capture(analyze):
    packets = [p for p in s.sql_login_failed() if b"O\0D\0B\0C\0" not in p[1]]  # as when it goes encrypted
    issue = analyze(packets, "sql_login_failed")[0]
    assert "login_method" not in issue.evidence
    assert "no muestra cómo" in issue.detail and "does not show how" in issue.detail_en
