"""Services seen from the capture: QUIC blocked, asymmetric routes, proxies and
WPAD, captive portals, NTP, IPv6 falling back to IPv4, and Microsoft 365 /
Teams / Zoom through the firewall.

Unit tests on synthetic CaptureState, plus one synthetic capture run through
tshark to check the fields the engine reads (NTP, HTTP Location, CONNECT, AAAA)."""
from __future__ import annotations

import struct

import pytest

from app.analysis.certs import CertInfo
from app.analysis.engine import (
    CaptureState,
    ConvState,
    DnsError,
    DnsQuery,
    TlsSessionState,
    analyze_pcap,
)
from app.analysis.services import NtpPair, Redirect, ServicesState, ntp_time, portal_vendor
from app.detectors import (
    asymmetric_route,
    captive_portal,
    ipv6_fallback,
    ntp_problems,
    proxy_problems,
    quic_blocked,
    saas_problems,
)
from app.models import HttpRequestRow
from app.tshark import find_tshark
from tests.pcap_builder import (
    ACK,
    MAC_A,
    MAC_B,
    PSH,
    SYN,
    _dns_name,
    _ip,
    dns_query,
    tcp,
    udp,
    write_pcap,
)


def _state(**kwargs) -> CaptureState:
    state = CaptureState(first_ts=0.0, last_ts=60.0)
    for key, value in kwargs.items():
        setattr(state, key, value)
    return state


def _conv(stream_id, src, dst, dst_port, **kwargs) -> ConvState:
    base = dict(stream_id=stream_id, src=src, src_port=50000 + stream_id, dst=dst,
                dst_port=dst_port, first_ts=1.0, last_ts=2.0)
    base.update(kwargs)
    return ConvState(**base)


def _row(method="GET", host="example.com", uri="/", status=200, time=1.0,
         server="10.0.0.80", client="10.0.0.1") -> HttpRequestRow:
    return HttpRequestRow(time=time, client=client, server=server, method=method,
                          host=host, uri=uri, status=status)


class TestQuic:
    def test_blocked_with_tcp_fallback_is_info(self):
        udp_conv = _conv(0, "10.0.0.1", "142.250.1.1", 443, packets=4, bytes_fwd=4800)
        tcp_conv = _conv(1, "10.0.0.1", "142.250.1.1", 443, first_ts=1.3, synack_seen=True)
        issues = quic_blocked.detect(_state(udp_convs={0: udp_conv}, tcp_convs={1: tcp_conv}))
        assert [i.type for i in issues] == ["quic_blocked"]
        assert issues[0].severity == "info"
        assert issues[0].evidence["fallback_servers"] == ["142.250.1.1"]

    def test_blocked_without_fallback_is_a_warning(self):
        udp_conv = _conv(0, "10.0.0.1", "151.101.1.1", 443, packets=3, bytes_fwd=3600)
        issues = quic_blocked.detect(_state(udp_convs={0: udp_conv}))
        assert issues[0].severity == "warning"
        assert issues[0].evidence["no_fallback_servers"] == ["151.101.1.1"]

    def test_answered_or_short_quic_is_ignored(self):
        answered = _conv(0, "10.0.0.1", "142.250.1.1", 443, packets=10, bytes_rev=5000)
        short = _conv(1, "10.0.0.1", "142.250.1.2", 443, packets=1)
        assert quic_blocked.detect(_state(udp_convs={0: answered, 1: short})) == []


class TestAsymmetricRoute:
    def _two_way(self, i):
        return _conv(i, "10.0.0.1", "10.0.1.%d" % i, 443, packets=10, ack_seen=True,
                     bytes_fwd=500, bytes_rev=5000)

    def _one_way(self, i, dst="10.9.9.9"):
        return _conv(i, "10.0.0.1", dst, 445, packets=8, ack_seen=True, bytes_fwd=800,
                     fwd_acks_unseen=True)

    def test_some_hosts_seen_one_way(self):
        convs = {i: self._two_way(i) for i in range(5)}
        convs.update({10: self._one_way(10), 11: self._one_way(11)})
        issues = asymmetric_route.detect(_state(tcp_convs=convs))
        assert len(issues) == 1
        assert issues[0].evidence["hosts"] == ["10.9.9.9"]
        assert issues[0].evidence["one_way_conversations"] == 2

    def test_mostly_one_way_is_the_capture_point(self):
        convs = {i: self._one_way(i) for i in range(4)}
        convs[9] = self._two_way(9)
        assert asymmetric_route.detect(_state(tcp_convs=convs)) == []

    def test_single_one_way_conversation_is_not_enough(self):
        convs = {i: self._two_way(i) for i in range(5)}
        convs[10] = self._one_way(10)
        assert asymmetric_route.detect(_state(tcp_convs=convs)) == []


class TestProxy:
    def test_407_connect_refused_and_missing_pac(self):
        rows = [
            _row(status=407),
            _row(method="CONNECT", host="blocked.example:443", uri="blocked.example:443", status=403),
            _row(method="CONNECT", host="ok.example:443", uri="ok.example:443", status=200),
            _row(host="10.0.0.81", uri="/proxy.pac", status=404, server="10.0.0.81"),
        ]
        types = [i.type for i in proxy_problems.detect(_state(http_requests=rows))]
        assert types == ["http_proxy_auth", "http_proxy_connect_failed", "proxy_pac_missing"]

    def test_unanswered_connect_at_the_end_of_the_capture_is_ignored(self):
        rows = [_row(method="CONNECT", uri="x.example:443", status=None, time=58.0)]
        assert proxy_problems.detect(_state(http_requests=rows)) == []

    def test_wpad_lookups(self):
        state = _state(dns_errors=[DnsError(rcode=3, name="wpad.corp.local", server="10.0.0.53",
                                            client="10.0.0.1")])
        state.dns_pending[("1", "x")] = [DnsQuery(ts=1.0, name="WPAD", server="10.0.0.53",
                                                  client="10.0.0.2")]
        issues = proxy_problems.detect(state)
        assert [i.type for i in issues] == ["wpad_not_found"]
        assert issues[0].severity == "info"
        assert issues[0].evidence["names"] == ["wpad", "wpad.corp.local"]


class TestCaptivePortal:
    def _redirect(self, host, target, portal=None):
        return Redirect(ts=1.0, client="10.0.0.1", server="1.2.3.4", host=host,
                        target_host=target, portal=portal)

    def test_connectivity_check_redirected(self):
        state = _state(services=ServicesState(redirects=[
            self._redirect("connectivitycheck.gstatic.com", "portal.guest.example")]))
        issues = captive_portal.detect(state)
        assert issues[0].type == "captive_portal"
        assert issues[0].evidence["connectivity_checks"] == ["connectivitycheck.gstatic.com"]

    def test_firewall_login_page(self):
        assert portal_vendor("10.0.0.1:1003/fgtauth") == "FortiGate"
        assert portal_vendor("192.168.1.1:6082/php/uid.php") == "Palo Alto"
        assert portal_vendor("www.example.com/login") is None
        state = _state(services=ServicesState(redirects=[
            self._redirect("intranet.example", "10.0.0.1", portal="FortiGate")]))
        assert captive_portal.detect(state)[0].evidence["portal"] == "FortiGate"

    def test_many_sites_to_an_internal_address(self):
        redirects = [self._redirect(h, "192.168.50.1") for h in ("a.example", "b.example")]
        assert len(captive_portal.detect(_state(services=ServicesState(redirects=redirects)))) == 1

    def test_public_consent_page_and_self_redirects_are_not_portals(self):
        redirects = [self._redirect("youtube.com", "consent.youtube.com"),
                     self._redirect("google.com", "consent.youtube.com"),
                     self._redirect("example.com", "example.com")]
        assert captive_portal.detect(_state(services=ServicesState(redirects=redirects))) == []


class TestNtp:
    def test_time_formats(self):
        assert ntp_time("Dec 16, 2025 10:13:20.500000000 UTC") == 1765880000.5
        assert ntp_time("2025-12-16T10:13:20.5Z") == 1765880000.5
        assert ntp_time("NULL") is None
        assert ntp_time("garbage") is None

    def test_unanswered_refused_and_offset(self):
        services = ServicesState(ntp={
            ("10.0.0.1", "10.0.0.123"): NtpPair(requests=2, replies=2, offsets=[300.5]),
            ("10.0.0.1", "10.0.0.124"): NtpPair(requests=1, replies=1, kiss="RATE"),
            ("10.0.0.1", "10.0.0.125"): NtpPair(requests=3, first_ts=1.0),
            ("10.0.0.1", "10.0.0.126"): NtpPair(requests=1, replies=1, offsets=[0.01]),
        })
        issues = ntp_problems.detect(_state(services=services))
        by_type = {i.type: i for i in issues}
        assert set(by_type) == {"ntp_clock_offset", "ntp_refused", "ntp_unanswered"}
        assert by_type["ntp_clock_offset"].severity == "critical"
        assert by_type["ntp_refused"].evidence["kiss_code"] == "RATE"


class TestIpv6Fallback:
    def test_ipv6_syn_unanswered_then_ipv4(self):
        v6 = _conv(0, "2001:db8::5", "2001:db8:1::10", 443, syn_ts=1.0, syn_count=2)
        v4 = _conv(1, "10.0.0.1", "93.184.216.34", 443, first_ts=3.1, synack_seen=True)
        state = _state(tcp_convs={0: v6, 1: v4},
                       resolved={"2001:db8:1::10": "app.example", "93.184.216.34": "app.example"})
        issues = ipv6_fallback.detect(state)
        assert issues[0].type == "ipv6_fallback"
        assert issues[0].severity == "warning"
        assert issues[0].evidence["max_delay_s"] == pytest.approx(2.1)

    def test_working_ipv6_is_not_reported(self):
        v6 = _conv(0, "2001:db8::5", "2001:db8:1::10", 443, syn_ts=1.0, synack_seen=True)
        state = _state(tcp_convs={0: v6}, resolved={"2001:db8:1::10": "app.example"})
        assert ipv6_fallback.detect(state) == []


class TestSaas:
    def test_teams_and_zoom_media_blocked(self):
        convs = {
            0: _conv(0, "10.0.0.1", "52.112.5.5", 3478, packets=5),
            1: _conv(1, "10.0.0.1", "170.114.1.1", 8801, packets=4),
            2: _conv(2, "10.0.0.1", "198.51.100.7", 3478, packets=5),  # some other STUN server
        }
        issues = saas_problems.detect(_state(udp_convs=convs))
        assert sorted(i.evidence["service"] for i in issues) == ["Teams", "Zoom"]

    def test_ssl_inspection_on_microsoft_365(self):
        cert = CertInfo(fingerprint="ab" * 32, subject_cn="*.teams.microsoft.com", subject_o=None,
                        issuer_cn="FG100F3G00000000", issuer_o="Fortinet", not_before=None,
                        not_after=None, self_signed=False)
        state = _state()
        state.tls_certs[cert.fingerprint] = cert
        state.tls_sessions[0] = TlsSessionState(stream_id=0, client="10.0.0.1", server="52.113.1.1",
                                                sni="teams.microsoft.com", cert_fp=cert.fingerprint)
        issues = saas_problems.detect(state)
        assert issues[0].type == "saas_ssl_inspection"
        assert issues[0].evidence["inspector"] == "FortiGate"

    def test_microsoft_365_through_a_proxy(self):
        rows = [_row(method="CONNECT", host="outlook.office365.com:443",
                     uri="outlook.office365.com:443", status=200)]
        issues = saas_problems.detect(_state(http_requests=rows))
        assert [(i.type, i.severity) for i in issues] == [("saas_via_proxy", "info")]


# --- End to end through tshark --------------------------------------------

CLIENT = "10.0.0.1"
CLIENT6 = "2001:db8::5"
APP6 = "2001:db8:1::10"
APP4 = "93.184.216.34"


def _eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return MAC_B + MAC_A + struct.pack("!H", ethertype) + payload


def _ntp(mode: int, stratum: int, refid: bytes, xmt: float = 0.0, rec: float = 0.0) -> bytes:
    def stamp(t: float) -> bytes:
        if not t:
            return b"\x00" * 8
        t += 2208988800
        return struct.pack("!II", int(t), int((t - int(t)) * 2 ** 32))
    return (struct.pack("!BBbbII4s", (4 << 3) | mode, stratum, 6, -20, 0, 0, refid)
            + b"\x00" * 16 + stamp(rec) + stamp(xmt))


def _ipv6_tcp(src: str, dst: str, sport: int, dport: int, seq: int, flags: int) -> bytes:
    import ipaddress
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)
    return (struct.pack("!IHBB", 0x60000000, len(header), 6, 64)
            + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + header)


def _dns_answer(txid: int, name: str, qtype: int, addr: bytes) -> bytes:
    question = _dns_name(name) + struct.pack("!HH", qtype, 1)
    return (struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question
            + b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(addr)) + addr)


def _http(sport: int, server: str, port: int, request: bytes, response: bytes, t: float):
    seq_c, seq_s = 1000, 9000
    return [
        (t, _eth(tcp(CLIENT, server, sport, port, seq_c, 0, SYN))),
        (t + 0.01, _eth(tcp(server, CLIENT, port, sport, seq_s, seq_c + 1, SYN | ACK))),
        (t + 0.02, _eth(tcp(CLIENT, server, sport, port, seq_c + 1, seq_s + 1, ACK))),
        (t + 0.03, _eth(tcp(CLIENT, server, sport, port, seq_c + 1, seq_s + 1, PSH | ACK,
                            payload=request))),
        (t + 0.05, _eth(tcp(server, CLIENT, port, sport, seq_s + 1, seq_c + 1 + len(request),
                            PSH | ACK, payload=response))),
    ]


def build_services_packets():
    import ipaddress
    T = 1765880000.0
    pkts = []
    # NTP: 300 s offset from one server, RATE kiss from another, silence from a third.
    pkts.append((T, _eth(udp(CLIENT, "10.0.0.123", 123, 123, _ntp(3, 0, b"\x00" * 4, xmt=T)))))
    pkts.append((T + 0.02, _eth(udp("10.0.0.123", CLIENT, 123, 123,
                                    _ntp(4, 2, b"GPS\x00", xmt=T + 300.02, rec=T + 300.01)))))
    pkts.append((T + 1, _eth(udp(CLIENT, "10.0.0.124", 123, 123, _ntp(3, 0, b"\x00" * 4, xmt=T)))))
    pkts.append((T + 1.02, _eth(udp("10.0.0.124", CLIENT, 123, 123, _ntp(4, 0, b"RATE")))))
    for i in range(3):
        pkts.append((T + 2 + i, _eth(udp(CLIENT, "10.0.0.125", 123, 123,
                                         _ntp(3, 0, b"\x00" * 4, xmt=T)))))
    # Captive portal: an OS connectivity check redirected to a FortiGate login page.
    pkts += _http(40001, "142.250.1.10", 80,
                  b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n",
                  b"HTTP/1.1 303 See Other\r\nLocation: http://10.0.0.254:1000/fgtauth?7a1b\r\n"
                  b"Content-Length: 0\r\n\r\n", T + 6)
    # Explicit proxy: CONNECT refused with 403, and Microsoft 365 through it.
    pkts += _http(40002, "10.0.0.80", 3128,
                  b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n",
                  b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", T + 7)
    pkts += _http(40003, "10.0.0.80", 3128,
                  b"CONNECT outlook.office365.com:443 HTTP/1.1\r\nHost: outlook.office365.com:443\r\n\r\n",
                  b"HTTP/1.1 200 Connection established\r\n\r\n", T + 8)
    # QUIC to a server that answers on TCP 443 afterwards.
    for i in range(4):
        pkts.append((T + 9 + i * 0.1, _eth(udp(CLIENT, "142.250.1.20", 51000, 443, b"\xc3" + b"q" * 1199))))
    pkts += _http(40004, "142.250.1.20", 443, b"\x16\x03\x01\x00\x00", b"\x16\x03\x03\x00\x00", T + 9.6)
    # Teams media relay on UDP 3478 with no answer.
    for i in range(4):
        pkts.append((T + 11 + i * 0.1, _eth(udp(CLIENT, "52.112.5.5", 50010, 3478, b"\x00\x01" + b"s" * 98))))
    # AAAA + A for app.example, a dead IPv6 SYN (sent twice), then IPv4 that works.
    pkts.append((T + 12, _eth(udp(CLIENT, "10.0.0.53", 53001, 53, dns_query(0x10, "app.example")))))
    pkts.append((T + 12.01, _eth(udp("10.0.0.53", CLIENT, 53, 53001,
                                     _dns_answer(0x10, "app.example", 28, ipaddress.ip_address(APP6).packed)))))
    pkts.append((T + 12.02, _eth(udp(CLIENT, "10.0.0.53", 53002, 53, dns_query(0x11, "app.example")))))
    pkts.append((T + 12.03, _eth(udp("10.0.0.53", CLIENT, 53, 53002,
                                     _dns_answer(0x11, "app.example", 1, _ip(APP4))))))
    pkts.append((T + 12.1, _eth(_ipv6_tcp(CLIENT6, APP6, 41000, 443, 500, SYN), 0x86DD)))
    pkts.append((T + 13.1, _eth(_ipv6_tcp(CLIENT6, APP6, 41000, 443, 500, SYN), 0x86DD)))
    pkts += _http(40005, APP4, 443, b"\x16\x03\x01\x00\x00", b"\x16\x03\x03\x00\x00", T + 14.6)
    pkts.append((T + 30, _eth(udp(CLIENT, "10.0.0.9", 53003, 9, b"end"))))  # keeps the capture going
    return sorted(pkts, key=lambda p: p[0])


@pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")
def test_services_end_to_end(tmp_path):
    path = tmp_path / "services.pcap"
    write_pcap(str(path), build_services_packets())
    result = analyze_pcap(find_tshark(), str(path), "services.pcap", path.stat().st_size)
    by_type = {}
    for issue in result.issues:
        by_type.setdefault(issue.type, []).append(issue)

    offset = by_type["ntp_clock_offset"][0]
    assert offset.severity == "critical"
    assert offset.evidence["offset_s"] == pytest.approx(300.0, abs=0.05)
    assert by_type["ntp_refused"][0].evidence["kiss_code"] == "RATE"
    assert by_type["ntp_unanswered"][0].evidence["server"] == "10.0.0.125"

    portal = by_type["captive_portal"][0]
    assert portal.evidence["portal"] == "FortiGate"
    assert portal.evidence["target"] == "10.0.0.254"
    assert "7a1b" not in str(portal.model_dump())  # the query string is dropped

    assert by_type["http_proxy_connect_failed"][0].evidence["statuses"] == {"403": 1}
    assert by_type["saas_via_proxy"][0].evidence["service"] == "Microsoft 365"
    quic = by_type["quic_blocked"][0]
    assert quic.severity == "info" and quic.evidence["fallback_servers"] == ["142.250.1.20"]
    assert by_type["saas_media_blocked"][0].evidence["service"] == "Teams"
    ipv6 = by_type["ipv6_fallback"][0]
    assert ipv6.evidence["names"] == ["app.example"]
    assert ipv6.evidence["max_delay_s"] == pytest.approx(2.5, abs=0.01)


def test_ipv6_attempt_that_fell_back_is_not_also_a_dead_syn():
    from app.detectors import tcp_syn_unanswered
    v6 = _conv(0, "2001:db8::5", "2001:db8:1::10", 443, syn_ts=1.0, syn_count=2)
    v4 = _conv(1, "10.0.0.1", "93.184.216.34", 443, first_ts=3.1, synack_seen=True)
    state = _state(tcp_convs={0: v6, 1: v4},
                   resolved={"2001:db8:1::10": "app.example", "93.184.216.34": "app.example"})
    assert tcp_syn_unanswered.detect(state) == []
    assert len(ipv6_fallback.detect(state)) == 1
