"""Repeatable proof of every issue: a display filter and the frames it matches.

A finding is easier to trust when someone else can check it. For each issue
``proof_filter`` builds a Wireshark display filter from its evidence, and
``attach_proofs`` asks tshark, in one extra pass, how many frames each filter
matches and which are the first and the last. An issue whose filter matches
nothing (or that this tshark rejects) gets no proof: a filter that shows an
empty list would be worse than none. The same pass counts those frames in equal
slices of the capture, for the map of when each kind of issue happened.

Filters are built only from values with a known shape (addresses, MACs, DNS
names, numbers) and never from free text of the capture, because the command
is meant to be pasted into a terminal. They avoid commas (io,stat splits on
them) and the Info column (its text changes between versions).
"""
from __future__ import annotations

import ipaddress
import logging
import math
import re
import shlex
import subprocess
import time
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .. import config
from ..decode_as import decode_as_args
from ..models import Issue, IssueProof
from . import winauth

_log = logging.getLogger("uvicorn.error")

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.IGNORECASE)
_DNS_NAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})$")
_SSRC = re.compile(r"^0x[0-9a-f]{1,8}$", re.IGNORECASE)
_SAFE_FILE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,120}$")
_PLACEHOLDER_FILE = "capture.pcapng"

_TUNNEL_PROTOCOLS = {
    "esp": "esp", "ike": "isakmp", "wireguard": "wg", "openvpn": "openvpn",
    "gre": "gre", "l2tp": "l2tp", "teredo": "teredo",
}
_CLEARTEXT = {
    "FTP": 'upper(ftp.request.command) == "PASS"',
    "POP3": 'upper(pop.request.command) == "PASS"',
    "IMAP": '(upper(imap.request.command) == "LOGIN" || upper(imap.request.command) == "AUTHENTICATE")',
    "SMTP": 'upper(smtp.req.command) == "AUTH"',
    "HTTP Basic": '(http.authbasic || http.authorization matches "^basic ")',
}
_INSECURE = {
    "Telnet": "telnet", "SMBv1": "tcp && smb", "SNMP v1": "snmp.version == 0",
    "SNMP v2c": "snmp.version == 1",
}
_FRAGMENT = "(ip.flags.mf == 1 || ip.frag_offset > 0 || ipv6.fraghdr)"
_SYN_OR_RST = "(tcp.flags.syn == 1 || tcp.flags.reset == 1)"

_TLS_ALERT = "tls.alert_message.desc == %d"

_SQL_ERROR = "(tds.error.number || mysql.error_code || pgsql.code)"

# What to look at inside the conversations an issue points to.
_STREAM_DETAIL = {
    "tcp_syn_rst": _SYN_OR_RST,
    "tcp_synack_rst": _SYN_OR_RST,
    "tcp_syn_unanswered": "tcp.flags.syn == 1",
    "tcp_slow_handshake": "tcp.flags.syn == 1",
    "mss_low": "tcp.flags.syn == 1",
    "mss_not_clamped": "tcp.flags.syn == 1",
    "tcp_retransmissions": "tcp.analysis.retransmission",
    "pmtud_blackhole": "tcp.analysis.retransmission",
    "tcp_zero_window": "tcp.analysis.zero_window",
    "tcp_window_full": "tcp.analysis.window_full",
    "tcp_dup_acks": "tcp.analysis.duplicate_ack",
    "tcp_out_of_order": "tcp.analysis.out_of_order",
    "tcp_lost_segments": "(tcp.analysis.lost_segment || tcp.analysis.ack_lost_segment)",
    "tcp_resets": "tcp.flags.reset == 1",
    "tcp_no_window_scaling": "tcp.flags.syn == 1",
    "tcp_no_sack": "tcp.flags.syn == 1",
    "tcp_idle_cut": "(tcp.time_delta >= %g || tcp.flags.reset == 1)" % config.IDLE_CUT_MIN_S,
    "tcp_delayed_ack_stalls": "tcp.len == 0 && tcp.time_delta >= %g" % config.DELACK_MIN_S,
    "tcp_slow_response": "tcp.len > 0 && tcp.time_delta >= %g" % config.TURN_SLOW_S,
    "smtp_rejected": "smtp.response.code >= 400",
    "sql_login_failed": _SQL_ERROR,
    "sql_errors": _SQL_ERROR,
    "tls_legacy_version": "tls.handshake.type == 2",
    "tls_suspicious_certificate": "tls.handshake.type == 11",
    "disguised_executable_download": "http.response",
}


# ── building blocks: each returns None unless the value has the right shape ──
def _num(value: object) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _ip(value: object, side: str = "addr") -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(address, "scope_id", None):
        return None
    return "%s.%s == %s" % ("ipv6" if address.version == 6 else "ip", side, address)


def _mac(value: object, field: str) -> Optional[str]:
    return "%s == %s" % (field, value.lower()) if isinstance(value, str) and _MAC.match(value) else None


def _name(value: object, field: str) -> Optional[str]:
    if not isinstance(value, str) or not _DNS_NAME.match(value):
        return None
    return '%s == "%s"' % (field, value)


def _items(value: object) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _any(parts: Iterable[Optional[str]]) -> Optional[str]:
    """OR of the parts; None when there is none or one of them is unusable."""
    found = list(dict.fromkeys(parts))
    if not found or None in found:
        return None
    return found[0] if len(found) == 1 else "(%s)" % " || ".join(p for p in found if p)


def _all(*parts: Optional[str]) -> Optional[str]:
    return None if None in parts else " && ".join(p for p in parts if p)


def _ips(values: object, side: str) -> Optional[str]:
    return _any(_ip(v, side) for v in _items(values))


def _macs(values: object, field: str) -> Optional[str]:
    return _any(_mac(v, field) for v in _items(values))


def _icmp(ev: dict) -> Optional[str]:
    reporter, kind, code = _ip(ev.get("reporter"), "src"), _num(ev.get("icmp_type")), _num(ev.get("code"))
    if reporter is None or kind is None or code is None:
        return None
    proto = "icmpv6" if reporter.startswith("ipv6") else "icmp"
    return "%s && %s.type == %d && %s.code == %d" % (reporter, proto, kind, proto, code)


def _frag_needed(ev: dict) -> Optional[str]:
    router = _ip(ev.get("router"), "src")
    if router is None:
        return None
    kind = "icmpv6.type == 2" if router.startswith("ipv6") else "icmp.type == 3 && icmp.code == 4"
    return _all(router, _ip(ev.get("affected_host"), "dst"), kind)


def _dns(ev: dict, response: Optional[str]) -> Optional[str]:
    """Unanswered queries (``response`` None) or the answers that match it."""
    side = "dst" if response is None else "src"
    what = "dns.flags.response == 0 && !dns.response_in" if response is None else response
    named = [_name(ev["query_name"], "dns.qry.name")] if "query_name" in ev else []
    return _all(what, _ip(ev.get("server"), side), *named)


def _tunnel(ev: dict) -> Optional[str]:
    proto = _TUNNEL_PROTOCOLS.get(str(ev.get("tunnel_type")))
    one_way = [("sender", "silent_peer"), ("initiator", "responder")]
    for source, target in one_way:
        if source in ev:
            return _all(proto, _ip(ev[source], "src"), _ip(ev.get(target), "dst"))
    return _all(proto, _ip(ev.get("peer_a")), _ip(ev.get("peer_b")))


def _df_too_big(ev: dict) -> Optional[str]:
    mtu = _num(ev.get("path_mtu"))
    return None if mtu is None else _all(_tunnel(ev), "ip.flags.df == 1 && ip.len > %d" % mtu)


def _port_scan(ev: dict) -> Optional[str]:
    probe = "tcp.flags.syn == 1 && tcp.flags.ack == 0"
    scanner = _ip(ev.get("scanner"), "src")
    if ev.get("kind") == "ports":
        return _all(scanner, _ip(ev.get("target"), "dst"), probe)
    port = _num(ev.get("port"))
    return None if port is None else _all(scanner, "tcp.dstport == %d" % port, probe)


def _insecure(ev: dict) -> Optional[str]:
    return _all(_INSECURE.get(str(ev.get("protocol"))), _ips(ev.get("servers"), "addr"))


def _cleartext(ev: dict) -> Optional[str]:
    return _all(_CLEARTEXT.get(str(ev.get("protocol"))), _ip(ev.get("server")))


def _saas_media(ev: dict) -> Optional[str]:
    ports = _any("udp.dstport == %d" % p if _num(p) is not None else None for p in _items(ev.get("ports")))
    return _all(ports, _ips(ev.get("servers"), "dst"))


def _sip_failures(ev: dict) -> Optional[str]:
    groups = []
    for row in _items(ev.get("by_server_and_code")):
        code = _num(row.get("code")) if isinstance(row, dict) else None
        server = _ip(row.get("server"), "src") if code is not None else None
        groups.append("(%s && sip.Status-Code == %d)" % (server, code) if server else None)
    return _any(groups)


def _sip_register(ev: dict) -> Optional[str]:
    code = _num(ev.get("code"))
    return None if code is None else _all(_ip(ev.get("registrar"), "src"), "sip.Status-Code == %d" % code)


def _rtp(ev: dict) -> Optional[str]:
    ssrc = ev.get("ssrc")
    exact = ["rtp.ssrc == %s" % ssrc.lower()] if isinstance(ssrc, str) and _SSRC.match(ssrc) else []
    return _all("rtp", _ip(ev.get("src"), "src"), _ip(ev.get("dst"), "dst"), *exact)


def _radius_unanswered(ev: dict) -> Optional[str]:
    port = _num(ev.get("server_port"))
    return None if port is None else _all(
        "radius && !radius.rspframe", _ip(ev.get("server"), "dst"), "udp.dstport == %d" % port)


def _windows(ev: dict) -> Optional[str]:
    """Only the answers with the codes of this issue: a normal logon also
    carries Kerberos errors (25) and SMB2 statuses (more processing required)."""
    reasons, protocols = ev.get("reasons") or {}, _items(ev.get("protocols"))
    kerberos = " || ".join("kerberos.error_code == %d" % code
                           for code, why in winauth.KERBEROS_REASONS.items() if why in reasons)
    smb = " || ".join("smb2.nt_status == 0x%08x" % code
                      for code, why in winauth.NTSTATUS_REASONS.items() if why in reasons)
    found = []
    if "Kerberos" in protocols and kerberos:
        found.append("(kerberos.msg_type == 30 && (%s))" % kerberos)
    if "SMB2" in protocols and smb:
        found.append("(smb2.cmd == 1 && (%s))" % smb)
    if "LDAP" in protocols:
        # The result code has a different field name in tshark 4.6; a refused
        # bind always explains itself in errorMessage.
        found.append('(ldap.protocolOp == 1 && ldap.errorMessage != "")')
    return _all(_any(found), _ip(ev.get("server"), "src"))


def _wlan(field: str, key: str, what: str) -> Callable[[dict], Optional[str]]:
    return lambda ev: _all(_mac(ev.get(key), field), what)


def _wifi_handshake(ev: dict) -> Optional[str]:
    return _all("eapol", _mac(ev.get("access_point"), "wlan.addr"), _mac(ev.get("client"), "wlan.addr"))


def _over(field: str, seconds: float) -> str:
    return "%s > %g" % (field, seconds)


_DISCONNECT = "(wlan.fc.type_subtype == 10 || wlan.fc.type_subtype == 12)"

_BY_TYPE: Dict[str, Callable[[dict], Optional[str]]] = {
    "icmp_unreachable": _icmp,
    "icmp_ttl_exceeded": _icmp,
    "icmp_frag_needed": _frag_needed,
    "dns_unanswered": lambda ev: _dns(ev, None),
    "dns_slow": lambda ev: _dns(ev, _over("dns.time", config.DNS_SLOW_THRESHOLD_S)),
    "dns_servfail": lambda ev: _dns(ev, "dns.flags.rcode == 2"),
    "dns_nxdomain": lambda ev: _all(_dns(ev, "dns.flags.rcode == 3"), _ip(ev.get("client"), "dst")),
    "wpad_not_found": lambda ev: _any(_name(n, "dns.qry.name") for n in _items(ev.get("names"))),
    "http_server_errors": lambda ev: _all("http.response.code >= 500", _ip(ev.get("server"), "src")),
    "http_client_errors": lambda ev: _all(
        "http.response.code >= 400 && http.response.code < 500", _ip(ev.get("server"), "src")),
    "http_slow": lambda ev: _all(_over("http.time", config.HTTP_SLOW_THRESHOLD_S), _ip(ev.get("server"), "src")),
    "http_proxy_auth": lambda ev: _all("http.response.code == 407", _ips(ev.get("proxies"), "src")),
    "http_proxy_connect_failed": lambda ev: _all(
        '(http.request.method == "CONNECT" || http.response.code >= 400)', _ips(ev.get("proxies"), "addr")),
    "proxy_pac_missing": lambda ev: _all("http", _ips(ev.get("servers"), "addr")),
    "captive_portal": lambda ev: _all(
        "http.response.code >= 300 && http.response.code < 400", _ips(ev.get("clients"), "dst")),
    "saas_media_blocked": _saas_media,
    "saas_via_proxy": lambda ev: _all('http.request.method == "CONNECT"', _ips(ev.get("proxies"), "dst")),
    "saas_ssl_inspection": lambda ev: _any(
        _name(n, "tls.handshake.extensions_server_name") for n in _items(ev.get("server_names"))),
    "quic_blocked": lambda ev: _all("udp.dstport == 443", _ips(ev.get("servers"), "dst")),
    "ntp_unanswered": lambda ev: _all("ntp", _ip(ev.get("client"), "src"), _ip(ev.get("server"), "dst")),
    "ntp_refused": lambda ev: _all("ntp", _ip(ev.get("server"), "src"), _ip(ev.get("client"), "dst")),
    "ntp_clock_offset": lambda ev: _all("ntp", _ip(ev.get("server"), "src"), _ip(ev.get("client"), "dst")),
    # Alerts outside a TCP conversation (EAP-TLS, DTLS).
    "tls_alert": lambda ev: _TLS_ALERT % ev["alert_code"] if _num(ev.get("alert_code")) else None,
    "tls_handshake_failure": lambda ev: _TLS_ALERT % 40,
    "dhcp_nak": lambda ev: "dhcp.option.dhcp == 6",
    "dhcp_declined": lambda ev: "dhcp.option.dhcp == 4",
    "dhcp_no_response": lambda ev: _all(
        "(dhcp.option.dhcp == 1 || dhcp.option.dhcp == 3)", _macs(ev.get("clients"), "dhcp.hw.mac_addr")),
    "dhcp_rogue_server": lambda ev: "(dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5)",
    "ipv6_rogue_ra": lambda ev: "icmpv6.type == 134",
    "ip_duplicate": lambda ev: _ip(ev.get("ip")) and "arp.src.proto_ipv4 == %s" % ev["ip"],
    "arp_spoofing": lambda ev: _mac(ev.get("mac"), "arp.src.hw_mac"),
    "arp_storm": lambda ev: "arp.opcode == 1",
    "stp_topology_change": lambda ev: "(stp.type == 0x80 || stp.flags.tc == 1)",
    "ospf_topology_change": lambda ev: "ospf.msg == 2",
    "fhrp_active_change": lambda ev: "vrrp" if ev.get("protocol") == "vrrp" else "hsrp",
    "routing_loop": lambda ev: _all(_ip(ev.get("src"), "src"), _ip(ev.get("dst"), "dst")),
    "periodic_outage": lambda ev: _over("frame.time_delta", config.OUTAGE_MIN_S),
    "ip_fragments_incomplete": lambda ev: _FRAGMENT,
    "ip_fragmentation_high": lambda ev: _FRAGMENT,
    "ip_fragment_overlap": lambda ev: _all(
        _FRAGMENT, _ip(ev.get("source"), "src"), _ip(ev.get("destination"), "dst")),
    "ipsec_outer_fragmentation": lambda ev: _all(
        _FRAGMENT, _ip(ev.get("gateway_a")), _ip(ev.get("gateway_b"))),
    "tunnel_mtu_inferred": _tunnel,
    "df_exceeds_tunnel_mtu": _df_too_big,
    "tunnel_handshake_no_response": _tunnel,
    "tunnel_renegotiation": _tunnel,
    "tunnel_one_way": _tunnel,
    "esp_one_way": _tunnel,
    "ike_no_response": lambda ev: _all(
        "isakmp", _ip(ev.get("initiator"), "src"), _ip(ev.get("responder"), "dst")),
    "ike_handshake_incomplete": lambda ev: _all("isakmp", _ip(ev.get("peer_a")), _ip(ev.get("peer_b"))),
    "port_scan": _port_scan,
    "insecure_protocol": _insecure,
    "cleartext_credentials": _cleartext,
    "radius_access_reject": lambda ev: _all("radius.code == 3", _ip(ev.get("server"), "src")),
    "radius_no_response": _radius_unanswered,
    "radius_slow": lambda ev: _all(
        _over("radius.time", config.RADIUS_SLOW_THRESHOLD_S), _ip(ev.get("server"), "src")),
    "radius_coa_nak": lambda ev: _all("(radius.code == 42 || radius.code == 45)", _ip(ev.get("nas"), "src")),
    "eap_method_rejected": lambda ev: "eap.type == 3",
    "eap_failure": lambda ev: "eap.code == 4",
    "eapol_supplicant_silent": lambda ev: "eap.code == 1",
    "eapol_start_unanswered": lambda ev: _all("eapol.type == 1", _macs(ev.get("supplicants"), "eth.src")),
    "windows_logon_failure": _windows,
    "windows_auth_misconfig": _windows,
    "sip_call_failures": _sip_failures,
    "sip_no_response": lambda ev: _all('sip.Method == "INVITE"', _ip(ev.get("server"), "dst")),
    "sip_register_failure": _sip_register,
    "rtp_one_way": _rtp,
    "rtp_quality": _rtp,
    "wifi_retries": _wlan("wlan.ta", "transmitter", "wlan.fc.type == 2 && wlan.fc.retry == 1"),
    "wifi_weak_signal": _wlan("wlan.ta", "transmitter", "wlan_radio.signal_dbm"),
    "wifi_low_data_rate": _wlan("wlan.ta", "transmitter", "wlan.fc.type == 2"),
    "wifi_channel_busy": _wlan("wlan.bssid", "bssid", "wlan.fc.type_subtype == 8"),
    "wifi_disconnects": _wlan("wlan.sa", "sender", _DISCONNECT),
    "wifi_deauth_flood": _wlan("wlan.sa", "sender", _DISCONNECT),
    "wifi_join_refused": _wlan("wlan.sa", "responder", "wlan.fixed.status_code != 0"),
    "wifi_handshake_failure": _wifi_handshake,
    "wifi_slow_roaming": _wlan(
        "wlan.addr", "client",
        "(wlan.fc.type_subtype == 2 || wlan.fc.type_subtype == 3 || wlan.fc.type_subtype == 11 || eapol)"),
}

_PING = "(icmp.type == 8 || icmp.type == 0 || icmpv6.type == 128 || icmpv6.type == 129)"
_BY_TYPE.update({
    "ping_loss": lambda ev: _all(_PING, _ip(ev.get("client")), _ip(ev.get("server"))),
    "ping_unanswered": lambda ev: _all(
        "(icmp.type == 8 || icmpv6.type == 128)", _ip(ev.get("client"), "src"), _ips(ev.get("servers"), "dst")),
    "snmp_unanswered": lambda ev: _all(
        "snmp && udp.dstport == 161", _ip(ev.get("client"), "src"), _ips(ev.get("servers"), "dst")),
    "dhcpv6_no_response": lambda ev: _all("dhcpv6", _ips(ev.get("clients"), "src")),
    "bgp_session_down": lambda ev: _all(
        "(bgp.type == 1 || bgp.type == 3)", _ip(ev.get("peer_a")), _ip(ev.get("peer_b"))),
    "broadcast_storm": lambda ev: "eth.dst == ff:ff:ff:ff:ff:ff && !arp",
    "microburst_loss": lambda ev: "(tcp.analysis.retransmission || tcp.analysis.lost_segment)",
})

# Evidence lists hold the first few values; these keys carry the real total.
# Address lists cut by the detector: a full one may leave some out.
_LIST_CAPS = {"clients": 10, "supplicants": 10, "servers": 5, "proxies": 5, "server_names": 10}
_TOTALS = ("attempts", "connections", "conversations", "sessions", "one_way_conversations")


def _streams(issue: Issue) -> Tuple[Optional[str], bool]:
    """Filter for the TCP conversations of the issue and whether some are left out."""
    ev = issue.evidence
    single = _num(ev.get("stream_id"))
    if single is None:
        single = _num(ev.get("tcp_stream"))
    if single is not None:
        return "tcp.stream == %d" % single, False
    ids = _items(ev.get("stream_ids"))
    total = next((t for t in (_num(ev.get(key)) for key in _TOTALS) if t is not None),
                 len(ids) + 1 if len(ids) in (5, 10) else len(ids))
    return _any(None if _num(i) is None else "tcp.stream == %d" % i for i in ids), total > len(ids)


def proof_filter(issue: Issue) -> Tuple[Optional[str], bool]:
    """(display filter, partial): partial when it covers only a sample of the issue."""
    streams, partial = _streams(issue)
    if streams is not None:
        detail = _STREAM_DETAIL.get(issue.type)
        if issue.type in ("tls_alert", "tls_handshake_failure"):
            code = _num(issue.evidence.get("alert_code"))
            detail = _TLS_ALERT % code if code is not None else None
        return (_all(streams, detail) if detail else streams), partial
    build = _BY_TYPE.get(issue.type)
    try:
        found = build(issue.evidence) if build else None
        cut = found is not None and any(
            len(values) >= cap and all(str(v) in found for v in values)
            for values, cap in ((_items(issue.evidence.get(k)), c) for k, c in _LIST_CAPS.items()))
        return found, cut
    except (AttributeError, KeyError, TypeError, ValueError):
        return None, False


def proof_command(display_filter: str, filename: str, decode_as: Optional[Sequence[str]] = None) -> str:
    """The tshark command that lists the frames. Safe to paste: see the module notes."""
    name = filename if _SAFE_FILE.match(filename or "") else _PLACEHOLDER_FILE
    args = ["tshark", "-n", "-r", name] + decode_as_args(decode_as) + ["-Y", display_filter]
    return " ".join(shlex.quote(a) for a in args)


# ── counting the frames ─────────────────────────────────────────────────────
_REJECTED = re.compile(r'Filter "frame\.number && \((?P<filter>.*)\)" is invalid')
_MAX_REJECTED = 5


def _parse_row(stdout: str, filters: Sequence[str]) -> Dict[str, Tuple[int, int, int]]:
    rows = _table(stdout, 3 * len(filters))
    if not rows:
        return {}
    values = rows[0]
    return {f: (values[3 * i], values[3 * i + 1], values[3 * i + 2]) for i, f in enumerate(filters)}


def _parse_slots(stdout: str, filters: Sequence[str]) -> Dict[str, List[int]]:
    rows = _table(stdout, len(filters))
    return {f: [row[i] for row in rows] for i, f in enumerate(filters)} if rows else {}


def _table(stdout: str, columns: int) -> List[List[int]]:
    """Rows of the io,stat table with that many columns; empty if any is odd."""
    rows: List[List[int]] = []
    for line in stdout.splitlines():
        if "<>" not in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")][1:]
        cells = [c for c in cells if c]
        if len(cells) != columns:  # the other table of the same pass
            continue
        if not all(c.isdigit() for c in cells):
            return []
        rows.append([int(c) for c in cells])
    return rows


def slot_seconds(duration_s: float) -> Optional[float]:
    """Length of a slice; None when the capture is too short to slice."""
    slots = config.PROOF_TIME_SLOTS
    if slots < 1 or duration_s < config.PROOF_MIN_DURATION_S:
        return None
    # tshark reads microseconds; one more, or the last packet falls out of the last slice.
    return (math.floor(duration_s / slots * 1e6) + 1) / 1e6


def count_frames(tshark_path: str, pcap_path: str, filters: Sequence[str], timeout_s: float,
                 decode_as: Optional[Sequence[str]] = None) -> Dict[str, Tuple[int, int, int]]:
    """filter -> (frames, first, last), all in one pass over the capture."""
    stdout, accepted = _statistics(tshark_path, pcap_path, filters, timeout_s, decode_as, None)
    return _parse_row(stdout, accepted)


def _statistics(tshark_path: str, pcap_path: str, filters: Sequence[str], timeout_s: float,
                decode_as: Optional[Sequence[str]], slot_s: Optional[float]) -> Tuple[str, List[str]]:
    """What tshark printed and the filters it accepted, in the order of its columns.

    A filter this tshark version does not accept is left out and the rest are
    tried again (tshark refuses it before reading any packet). io,stat prints
    no row when the last packet is not later than the first (a single packet,
    files joined out of order): those captures get no proof.
    """
    pending = list(dict.fromkeys(filters))
    deadline = time.monotonic() + timeout_s
    for _ in range(_MAX_REJECTED + 1):
        if not pending:
            break
        columns = ["%s(frame.number)frame.number && (%s)" % (func, f)
                   for f in pending for func in ("COUNT", "MIN", "MAX")]
        cmd = [tshark_path, "-r", pcap_path, "-n", "-q"] + decode_as_args(decode_as)
        cmd += ["-z", "io,stat,0," + ",".join(columns)]
        if slot_s is not None:
            cmd += ["-z", "io,stat,%.6f,%s" % (slot_s, ",".join(columns[::3]))]
        try:
            done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=max(1.0, deadline - time.monotonic()))
        except (OSError, subprocess.TimeoutExpired):
            break
        rejected = _REJECTED.search(done.stderr.decode("utf-8", "replace"))
        if rejected is None:
            return done.stdout.decode("utf-8", "replace"), pending
        if rejected.group("filter") not in pending:
            break
        pending.remove(rejected.group("filter"))
        # Filters can name hosts of the capture: only the fact is logged.
        _log.warning("tshark no acepta el filtro de prueba de un aviso; se omite.")
    return "", []


def attach_proofs(issues: Sequence[Issue], tshark_path: str, pcap_path: str, filename: str,
                  timeout_s: float, decode_as: Optional[Sequence[str]] = None,
                  duration_s: float = 0.0) -> None:
    """Fill ``issue.proof`` for the first PROOF_MAX_ISSUES issues (worst first)."""
    wanted: List[Tuple[Issue, str, bool]] = []
    for issue in issues[:config.PROOF_MAX_ISSUES]:
        display_filter, partial = proof_filter(issue)
        if display_filter:
            wanted.append((issue, display_filter, partial))
    if not wanted:
        return
    slot_s = slot_seconds(duration_s)
    stdout, accepted = _statistics(tshark_path, pcap_path, [f for _, f, _ in wanted], timeout_s,
                                   decode_as, slot_s)
    counts = _parse_row(stdout, accepted)
    slots = _parse_slots(stdout, accepted) if slot_s is not None else {}
    for issue, display_filter, partial in wanted:
        frames, first, last = counts.get(display_filter, (0, 0, 0))
        if frames:
            issue.proof = IssueProof(
                filter=display_filter, frames=frames, first_frame=first, last_frame=last,
                partial=partial, command=proof_command(display_filter, filename, decode_as),
                slots=slots.get(display_filter, []),
                slot_s=slot_s if display_filter in slots else None)


def frames_text(proof: IssueProof, lang: str) -> str:
    """'42 tramas, de la 10 a la 93', for the report and the command line."""
    en = lang == "en"
    if proof.frames == 1:
        text = ("1 frame (number %d)" if en else "1 trama (la %d)") % proof.first_frame
    else:
        text = ("%d frames, from %d to %d" if en else "%d tramas, de la %d a la %d") % (
            proof.frames, proof.first_frame, proof.last_frame)
    if proof.partial:
        text += "; only the first cases" if en else "; solo los primeros casos"
    return text
