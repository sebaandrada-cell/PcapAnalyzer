"""Test bench: network faults and healthy captures, built packet by packet.

Each fault says which issue type must explain it, or None while no detector
covers it (the gap is then written down, not forgotten). Healthy captures must
give no critical or warning issue. Everything is synthetic: it proves that a
pattern is recognised, not how often it happens in real networks.
"""
from __future__ import annotations

import struct
from typing import Callable, Dict, List, Optional, Tuple

from tests import pcap_builder as b

T0 = 1_765_880_000.0
C, S = "10.0.0.10", "10.0.1.20"
Packets = List[Tuple[float, bytes]]

WSCALE = b"\x01\x03\x03\x08"
SACK = b"\x01\x01\x04\x02"
ALL_OPTIONS = b.mss_option(1460) + SACK + WSCALE


def eth(payload: bytes, up: bool = True, ethertype: int = 0x0800) -> bytes:
    src, dst = (b.MAC_A, b.MAC_B) if up else (b.MAC_B, b.MAC_A)
    return dst + src + struct.pack("!H", ethertype) + payload


class Conv:
    """A TCP conversation captured at the client, with its own clock."""

    def __init__(self, cport: int, sport: int, start: float, rtt: float = 0.02,
                 client_options: bytes = ALL_OPTIONS, server_options: bytes = ALL_OPTIONS) -> None:
        self.cport, self.sport, self.t, self.rtt = cport, sport, start, rtt
        self.cseq, self.sseq = 1000, 5000
        self.packets: Packets = []
        self._send(True, b.SYN, options=client_options)
        self.cseq += 1
        self.t += rtt
        self._send(False, b.SYN | b.ACK, options=server_options)
        self.sseq += 1
        self.t += 0.0001
        self._send(True, b.ACK)

    def _send(self, up: bool, flags: int, data: bytes = b"", options: bytes = b"",
              window: int = 64000) -> None:
        ends = (C, S, self.cport, self.sport) if up else (S, C, self.sport, self.cport)
        seq, ack = (self.cseq, self.sseq) if up else (self.sseq, self.cseq)
        ip = b.tcp(*ends, seq, 0 if flags == b.SYN else ack, flags, window, data, options)
        self.packets.append((self.t, eth(ip, up)))
        if up:
            self.cseq += len(data)
        else:
            self.sseq += len(data)

    def up(self, data: bytes, wait: float = 0.0) -> None:
        self.t += wait
        self._send(True, b.PSH | b.ACK, data)

    def down(self, data: bytes, wait: float = 0.0) -> None:
        self.t += wait
        self._send(False, b.PSH | b.ACK, data)

    def ack(self, up: bool, wait: float = 0.0, window: int = 64000) -> None:
        self.t += wait
        self._send(up, b.ACK, window=window)

    def reset(self, up: bool, wait: float = 0.0) -> None:
        self.t += wait
        self._send(up, b.RST | b.ACK)

    def close(self) -> None:
        self.t += 0.01
        self._send(True, b.FIN | b.ACK)
        self.cseq += 1
        self.t += self.rtt
        self._send(False, b.FIN | b.ACK)
        self.sseq += 1
        self._send(True, b.ACK)


def tls_data(size: int) -> bytes:
    return b"\x17\x03\x03" + struct.pack("!H", size) + bytes((i * 37 + 11) % 256 for i in range(size))


def _join(convs: List[Conv]) -> Packets:
    return [p for conv in convs for p in conv.packets]


def _https(cport: int, start: float, requests: int, think: float, pause: float = 0.01) -> Conv:
    conv = Conv(cport, 443, start)
    for _ in range(requests):
        conv.up(tls_data(300), pause)
        conv.ack(False, 0.02)
        conv.down(tls_data(900), think)
        conv.ack(True, 0.001)
    return conv


# ── faults ──────────────────────────────────────────────────────────────────
def slow_https_server() -> Packets:
    return _join([_https(50000 + i, T0 + i * 4, 3, 2.5) for i in range(6)])


def delayed_ack() -> Packets:
    conv = Conv(50100, 9000, T0)
    for _ in range(12):
        conv.up(b"H" * 20, 0.0005)
        conv.ack(False, 0.2)
        conv.up(b"B" * 60, 0.0001)
        conv.down(b"R" * 50, 0.021)
    return conv.packets


def _idle(resets: bool) -> Packets:
    convs = []
    for i in range(3):
        conv = Conv(50200 + i, 1433, T0 + i)
        for _ in range(3):
            conv.up(b"q" * 80, 0.05)
            conv.down(b"r" * 200, 0.03)
        conv.ack(True, 0.01)
        conv.t += 3600
        conv.up(b"q" * 80)
        if resets:
            conv.reset(False, 0.02)
        else:
            for wait in (0.3, 0.6, 1.2, 2.4):
                conv.cseq -= 80
                conv.up(b"q" * 80, wait)
        convs.append(conv)
    return _join(convs)


def idle_cut_with_reset() -> Packets:
    return _idle(True)


def idle_cut_in_silence() -> Packets:
    return _idle(False)


def bgp_hold_timer() -> Packets:
    marker, convs = b"\xff" * 16, []
    for i in range(3):
        conv = Conv(50300 + i, 179, T0 + i * 60)
        conv.up(marker + struct.pack("!HBBHH4sB", 29, 1, 4, 65001, 90, b"\1" * 4, 0), 0.01)
        conv.down(marker + struct.pack("!HBBHH4sB", 29, 1, 4, 65002, 90, b"\2" * 4, 0), 0.02)
        conv.up(marker + struct.pack("!HB", 19, 4), 0.01)
        conv.down(marker + struct.pack("!HB", 19, 4), 0.02)
        conv.down(marker + struct.pack("!HBBB", 21, 3, 4, 0), 40)
        convs.append(conv)
    return _join(convs)


def udp_bursts() -> Packets:
    return [(T0 + i * 3 + k * 0.000012, eth(b.udp(S, C, 5000, 6000, b"x" * 1400, i * 400 + k + 1), False))
            for i in range(10) for k in range(400)]


def _bursts(losses: bool) -> Packets:
    """An idle-looking link with ten 5 ms bursts, and a quiet TCP session that
    loses a segment right after each one (or never)."""
    conv = Conv(50350, 9100, T0)
    for k in range(150):
        conv.t = T0 + 0.1 + k * 0.2
        conv.up(b"q" * 60)
        if losses and k % 15 == 0:
            conv.cseq -= 60
            conv.up(b"q" * 60, 0.05)
        conv.down(b"r" * 60, 0.021)
    return udp_bursts() + conv.packets


def microbursts() -> Packets:
    return _bursts(True)


def broadcast_storm() -> Packets:
    return [(T0 + k * 0.0002, b.MAC_BCAST + bytes([2, 0, 0, 0, 0, k % 5]) + b"\x08\x00"
             + b.udp("10.0.0.%d" % (k % 5 + 1), "10.0.0.255", 137, 5555, b"y" * 60, k % 7 + 1))
            for k in range(8000)]


def _bulk(server_options: bytes, rounds: int = 12) -> Packets:
    conv = Conv(50400, 445, T0, rtt=0.15, server_options=server_options)
    for _ in range(rounds):
        for _ in range(44):
            conv.down(b"d" * 1460)
            conv.t += 0.0001
        conv.ack(True, 0.15, window=65535)
    return conv.packets


def no_window_scaling() -> Packets:
    return _bulk(b.mss_option(1460))


def smtp_rejected() -> Packets:
    conv = Conv(50500, 25, T0)
    conv.down(b"220 mail ESMTP\r\n", 0.02)
    for _ in range(3):
        conv.up(b"MAIL FROM:<a@example.com>\r\n", 0.01)
        conv.down(b"250 OK\r\n", 0.02)
        conv.up(b"RCPT TO:<b@example.net>\r\n", 0.01)
        conv.down(b"550 5.7.1 Relay access denied\r\n", 0.02)
    return conv.packets


def _pings(lost: Callable[[int], bool]) -> Packets:
    packets = []
    for k in range(60):
        echo = struct.pack("!HH", 7, k) + b"p" * 32
        for reply in (False, True):
            if reply and lost(k):
                continue
            body = bytes([0 if reply else 8, 0, 0, 0]) + echo
            body = body[:2] + struct.pack("!H", b._checksum(body)) + body[4:]
            ends = (S, C) if reply else (C, S)
            packets.append((T0 + k + 0.03 * reply, eth(b.ipv4(*ends, 1, body, k + 1 + 1000 * reply), not reply)))
    return packets


def ping_loss() -> Packets:
    return _pings(lambda k: k % 5 in (1, 3))


def snmp_unanswered() -> Packets:
    get = bytes.fromhex("302602010104017aa01e0201010201000201003013301106082b060102010103000500")
    get = b"\x30" + bytes([len(get) - 2]) + get[2:]
    return [(T0 + k * 5, eth(b.udp(C, S, 40000 + k // 4, 161, get, k + 1))) for k in range(12)]


def tds_login7(integrated: bool = False) -> bytes:
    """A well-formed LOGIN7: SQL Server authentication, or Windows (SSPI) when `integrated`."""
    def text(value: str) -> bytes:
        return value.encode("utf-16-le")
    sspi = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + b"\0" * 16 if integrated else b""
    names = ["WS01", "" if integrated else "app", "" if integrated else "x" * 8, "erp", "SQL1", "",
             "ODBC", "", "ventas"]
    fixed, data = 94, b""
    pairs = b""
    for name in names:
        pairs += struct.pack("<HH", fixed + len(data), len(name))
        data += text(name)
    tail = struct.pack("<HH", fixed + len(data), len(sspi)) + struct.pack("<HHHHI", 0, 0, 0, 0, 0)
    head = struct.pack("<IIIIIBBBBiI", 0x74000004, 4096, 7, 1234, 0, 0xE0, 0x83 if integrated else 0x03,
                       0, 0, 0, 0x0409)
    body = head + pairs + b"\0" * 6 + tail + data + sspi
    return struct.pack("<I", 4 + len(body)) + body


def sql_login_failed(integrated: bool = False, code: int = 18456) -> Packets:
    message = "Login failed for user 'app'.".encode("utf-16-le")
    body = (struct.pack("<IBBH", code, 1, 14, len(message) // 2) + message
            + b"\x04" + "SQL1".encode("utf-16-le") + b"\0" + struct.pack("<I", 1))
    token = b"\xaa" + struct.pack("<H", len(body)) + body + b"\xfd" + struct.pack("<HHQ", 2, 0, 0)

    def tds(kind: int, data: bytes) -> bytes:
        return struct.pack("!BBHHBB", kind, 1, 8 + len(data), 0, 1, 0) + data
    convs = []
    for i in range(4):
        conv = Conv(50600 + i, 1433, T0 + i)
        conv.up(tds(0x12, b"\xff" + b"\0" * 5), 0.01)
        conv.down(tds(4, b"\xff" + b"\0" * 5), 0.02)
        conv.up(tds(0x10, tds_login7(integrated)), 0.01)
        conv.down(tds(4, token), 0.03)
        conv.close()
        convs.append(conv)
    return _join(convs)


def _router_advert(flags: int) -> Tuple[float, bytes]:
    source = bytes.fromhex("fe80" + "00" * 13 + "fe")
    target = bytes.fromhex("ff02" + "00" * 13 + "01")
    icmp = struct.pack("!BBHBBHII", 134, 0, 0, 64, flags, 1800, 0, 0)
    pseudo = source + target + struct.pack("!II", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", b._checksum(pseudo + icmp)) + icmp[4:]
    ip = struct.pack("!IHBB", 0x60000000, len(icmp), 58, 255) + source + target + icmp
    return T0 - 1, bytes.fromhex("333300000001") + b.MAC_B + b"\x86\xdd" + ip


def dhcpv6_unanswered(managed: bool = True) -> Packets:
    source = bytes.fromhex("fe80" + "00" * 13 + "01")
    target = bytes.fromhex("ff02" + "00" * 11 + "010002")
    packets = [_router_advert(0x80)] if managed else []
    for k in range(8):
        dhcp = b"\x01\x00\x00\x4d" + struct.pack("!HHH", 8, 2, k * 100)
        udp = struct.pack("!HHHH", 546, 547, 8 + len(dhcp), 0) + dhcp
        ip = struct.pack("!IHBB", 0x60000000, len(udp), 17, 1) + source + target + udp
        packets.append((T0 + k * 4, bytes.fromhex("333300010002") + b.MAC_A + b"\x86\xdd" + ip))
    return packets


def _polling(quiet: Callable[[float], bool]) -> Packets:
    convs = [Conv(50700 + i, 443, T0 + i * 0.1) for i in range(6)]
    for i, conv in enumerate(convs):
        for k in range(480):
            offset = 1 + k * 0.5 + i * 0.07
            if quiet(offset):
                continue
            conv.t = T0 + offset
            conv.up(tls_data(60))
            conv.down(tls_data(100), 0.02)
            conv.ack(True, 0.001)
    return _join(convs)


def periodic_outage() -> Packets:
    return _polling(lambda offset: 40 < offset % 50 < 48)


# ── healthy ─────────────────────────────────────────────────────────────────
def healthy_https() -> Packets:
    convs = [_https(51000 + i, T0 + i, 5, 0.03, pause=0.4) for i in range(5)]
    for conv in convs:
        conv.close()
    return _join(convs)


def healthy_idle_session() -> Packets:
    """An SSH-like session left alone for an hour that answers when used again."""
    conv = Conv(51100, 22, T0)
    for _ in range(3):
        conv.up(b"k" * 48, 0.3)
        conv.down(b"o" * 80, 0.021)
        conv.ack(True, 0.04)
        conv.t += 3600
    conv.up(b"k" * 48)
    conv.down(b"o" * 80, 0.021)
    conv.close()
    return conv.packets


def healthy_idle_close() -> Packets:
    """A server that closes the connections nobody uses: normal."""
    conv = _https(51200, T0, 3, 0.03)
    conv.reset(False, 120)
    return conv.packets


def healthy_download() -> Packets:
    return _bulk(ALL_OPTIONS)


def healthy_minute_poll() -> Packets:
    """An agent that reports once a minute: regular silence, nothing broken."""
    return _join([_https(51300 + k, T0 + 60 * k, 2, 0.03) for k in range(6)])


def healthy_steady_traffic() -> Packets:
    return _polling(lambda offset: False)


def healthy_ping() -> Packets:
    return _pings(lambda k: False)


def healthy_long_poll() -> Packets:
    """A browser tab that waits for news: the server answers when it has some."""
    return _join([_https(51400 + i, T0 + i, 5, 25.0) for i in range(3)])


def healthy_tls13_tickets() -> Packets:
    """Session tickets half a second before the client asks for anything."""
    convs = []
    for i in range(5):
        conv = Conv(51500 + i, 443, T0 + i)
        conv.up(tls_data(53), 0.01)
        conv.down(tls_data(250), 0.02)
        conv.up(tls_data(300), 2)
        conv.down(tls_data(900), 0.04)
        conv.close()
        convs.append(conv)
    return _join(convs)


def healthy_bursts() -> Packets:
    return _bursts(False)


def healthy_windows_without_ipv6() -> Packets:
    """Windows asks for DHCPv6 even where nobody uses IPv6."""
    return dhcpv6_unanswered(managed=False)


FAULTS: Dict[str, Tuple[Callable[[], Packets], Optional[str]]] = {
    "slow_https_server": (slow_https_server, "tcp_slow_response"),
    "delayed_ack": (delayed_ack, "tcp_delayed_ack_stalls"),
    "idle_cut_with_reset": (idle_cut_with_reset, "tcp_idle_cut"),
    "idle_cut_in_silence": (idle_cut_in_silence, "tcp_idle_cut"),
    "bgp_hold_timer": (bgp_hold_timer, "bgp_session_down"),
    "microbursts": (microbursts, "microburst_loss"),
    "broadcast_storm": (broadcast_storm, "broadcast_storm"),
    "no_window_scaling": (no_window_scaling, "tcp_no_window_scaling"),
    "smtp_rejected": (smtp_rejected, "smtp_rejected"),
    "ping_loss": (ping_loss, "ping_loss"),
    "snmp_unanswered": (snmp_unanswered, "snmp_unanswered"),
    "sql_login_failed": (sql_login_failed, "sql_login_failed"),
    "dhcpv6_unanswered": (dhcpv6_unanswered, "dhcpv6_no_response"),
    "periodic_outage": (periodic_outage, "periodic_outage"),
}

HEALTHY: Dict[str, Callable[[], Packets]] = {
    "https": healthy_https,
    "idle_session": healthy_idle_session,
    "idle_close": healthy_idle_close,
    "download": healthy_download,
    "minute_poll": healthy_minute_poll,
    "steady_traffic": healthy_steady_traffic,
    "ping": healthy_ping,
    "long_poll": healthy_long_poll,
    "tls13_tickets": healthy_tls13_tickets,
    "bursts": healthy_bursts,
    "windows_without_ipv6": healthy_windows_without_ipv6,
}
