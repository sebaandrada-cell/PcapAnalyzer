"""Requests that get no answer, and refusals in the protocol's own words.

Ping, SNMP and DHCPv6 are paired with their answers; BGP, SMTP and the SQL
protocols say why they refuse, and only that reason is kept.

Privacy: codes and addresses only. Never an SNMP community, a mail address, a
database user or the text of a query or of an error.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .. import config
from ..tshark import field as fget

Pair = Tuple[str, str]

_ENHANCED = re.compile(r"^\s*([245]\.\d{1,3}\.\d{1,3})\b")
_SQLSTATE = re.compile(r"^[0-9A-Z]{5}$")
_SMTP_COMMANDS = {"HELO", "EHLO", "MAIL", "RCPT", "DATA", "AUTH", "STARTTLS", "BDAT"}
_DHCPV6_ASKS = {1: "solicit", 3: "request", 5: "renew", 6: "rebind", 11: "information"}
_DHCPV6_ANSWERS = {2, 7}
_BGP_OPEN, _BGP_NOTIFICATION = 1, 3
_TDS_INTEGRATED_SECURITY = 0x80  # fIntSecurity in OptionFlags2 of LOGIN7 ([MS-TDS] 2.2.6.4)
_BGP_MINOR = {2: "bgp.notify.minor_error_open", 6: "bgp.notify.minor_error_cease"}


@dataclass
class PingPair:
    sent: List[float] = field(default_factory=list)
    rtts: List[Optional[float]] = field(default_factory=list)
    waiting: Dict[Tuple[str, str], int] = field(default_factory=dict)
    ttls: Set[str] = field(default_factory=set)  # several: a traceroute


@dataclass
class Counted:
    requests: int = 0
    replies: int = 0


@dataclass
class Dhcpv6Txn:
    kinds: Set[str] = field(default_factory=set)
    attempts: int = 0
    answered: bool = False


@dataclass
class BgpPeers:
    sessions: Set[str] = field(default_factory=set)  # TCP connections with an OPEN
    # (who gives up, code, subcode) -> times
    notifications: Dict[Tuple[str, int, int], int] = field(default_factory=dict)


@dataclass
class Refusal:
    count: int = 0
    clients: Set[str] = field(default_factory=set)
    streams: Set[int] = field(default_factory=set)


@dataclass
class RequestsState:
    pings: Dict[Pair, PingPair] = field(default_factory=dict)
    ping6_expired: Set[str] = field(default_factory=set)  # hosts told "hop limit exceeded"
    snmp: Dict[Pair, Counted] = field(default_factory=dict)
    dhcpv6: Dict[Tuple[str, str], Dhcpv6Txn] = field(default_factory=dict)  # (client, xid)
    dhcpv6_servers: Set[str] = field(default_factory=set)
    ra_managed: Set[str] = field(default_factory=set)  # routers that send hosts to DHCPv6
    ra_other: Set[str] = field(default_factory=set)  # ... only for DNS and the like
    bgp: Dict[Pair, BgpPeers] = field(default_factory=dict)
    smtp_command: Dict[str, str] = field(default_factory=dict)  # stream -> last command
    # (server, reply code, enhanced code, command)
    smtp: Dict[Tuple[str, int, str, str], Refusal] = field(default_factory=dict)
    sql: Dict[Tuple[str, str, str], Refusal] = field(default_factory=dict)  # (server, engine, code)
    # TCP stream -> how its SQL Server login was attempted ("sql" or "windows"),
    # when the login packet is readable. Only the flag: never the account.
    sql_login_method: Dict[int, str] = field(default_factory=dict)


def _int(value) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _ints(layers: dict, name: str) -> List[int]:
    value = layers.get(name.replace(".", "_"))
    values = value if isinstance(value, list) else [value]
    return [n for n in map(_int, values) if n is not None]


def _slot(table: dict, key, make):
    found = table.get(key)
    if found is None and len(table) < config.MAX_REQUEST_PAIRS:
        found = table[key] = make()
    return found


def _ping(state: RequestsState, asks: bool, key: Tuple[str, str], src: str, dst: str, ts: float,
          ttl: Optional[str] = None) -> None:
    if asks:
        pair = _slot(state.pings, (src, dst), PingPair)
        if pair is None or len(pair.sent) >= config.MAX_PINGS_PER_PAIR:
            return
        previous = pair.waiting.get(key)
        if previous is not None and ts - pair.sent[previous] < 0.001:
            return  # the same frame, seen twice by the capture
        if ttl is not None and len(pair.ttls) < 5:
            pair.ttls.add(ttl)
        pair.waiting[key] = len(pair.sent)
        pair.sent.append(ts)
        pair.rtts.append(None)
        return
    pair = state.pings.get((dst, src))
    index = pair.waiting.pop(key, None) if pair is not None else None
    if pair is not None and index is not None:
        pair.rtts[index] = max(0.0, ts - pair.sent[index])


def _refused(table: dict, key: tuple, client: str, stream: Optional[str]) -> None:
    refusal = _slot(table, key, Refusal)
    if refusal is None:
        return
    refusal.count += 1
    number = _int(stream)
    if len(refusal.clients) < 100:
        refusal.clients.add(client)
    if number is not None and len(refusal.streams) < 100:
        refusal.streams.add(number)


def _bgp(state: RequestsState, layers: dict, src: str, dst: str) -> None:
    kinds = _ints(layers, "bgp.type")
    if _BGP_OPEN not in kinds and _BGP_NOTIFICATION not in kinds:
        return
    peers = _slot(state.bgp, (min(src, dst), max(src, dst)), BgpPeers)
    if peers is None:
        return
    if _BGP_OPEN in kinds and len(peers.sessions) < 1000:
        peers.sessions.add(fget(layers, "tcp.stream") or "")
    for major in _ints(layers, "bgp.notify.major_error")[:1]:
        minor = _ints(layers, _BGP_MINOR[major])[:1] if major in _BGP_MINOR else []
        key = (src, major, minor[0] if minor else 0)
        if key in peers.notifications or len(peers.notifications) < 50:
            peers.notifications[key] = peers.notifications.get(key, 0) + 1


def _smtp(state: RequestsState, layers: dict, src: str, dst: str) -> None:
    stream = fget(layers, "tcp.stream")
    if stream is None:
        return
    command = fget(layers, "smtp.req.command")
    if command is not None:
        name = command.strip().upper()
        if name in _SMTP_COMMANDS and (
                stream in state.smtp_command or len(state.smtp_command) < config.MAX_CONVERSATIONS):
            state.smtp_command[stream] = name
        return
    code = _int(fget(layers, "smtp.response.code"))
    if code is None or not 400 <= code <= 599:
        return
    last = state.smtp_command.get(stream, "")
    if code in (500, 502) and last in ("EHLO", ""):
        return  # an old server that only knows HELO: the client tries again
    enhanced = _ENHANCED.match(fget(layers, "smtp.rsp.parameter") or "")
    _refused(state.smtp, (src, code, enhanced.group(1) if enhanced else "", last), dst, stream)


def _sql(state: RequestsState, layers: dict, chain: List[str], src: str, dst: str) -> None:
    codes: List[Tuple[str, str]] = []
    if "tds" in chain:
        codes = [("SQL Server", str(n)) for n in _ints(layers, "tds.error.number")]
        flags = _ints(layers, "tds.7login.option_flags2")[:1]
        stream = _int(fget(layers, "tcp.stream"))
        if flags and stream is not None and (
                stream in state.sql_login_method or len(state.sql_login_method) < config.MAX_CONVERSATIONS):
            state.sql_login_method[stream] = "windows" if flags[0] & _TDS_INTEGRATED_SECURITY else "sql"
    elif "mysql" in chain:
        codes = [("MySQL", str(n)) for n in _ints(layers, "mysql.error_code")]
    elif "pgsql" in chain:
        value = layers.get("pgsql_code")
        states = value if isinstance(value, list) else [value]
        # 00 is success and 01 a warning.
        codes = [("PostgreSQL", s) for s in states
                 if isinstance(s, str) and _SQLSTATE.match(s) and s[:2] not in ("00", "01")]
    for engine, code in codes[:10]:
        _refused(state.sql, (src, engine, code), dst, fget(layers, "tcp.stream"))


def track(state: RequestsState, layers: dict, chain: List[str], src: Optional[str],
          dst: Optional[str], ts: float) -> None:
    if not src or not dst:
        return
    if "icmp" in chain:
        kind = _int(fget(layers, "icmp.type"))
        if kind in (0, 8):
            key = (fget(layers, "icmp.ident") or "", fget(layers, "icmp.seq") or "")
            _ping(state, kind == 8, key, src, dst, ts, fget(layers, "ip.ttl"))
        return
    if "icmpv6" in chain:
        kind = _int(fget(layers, "icmpv6.type"))
        if kind in (128, 129):
            key = (fget(layers, "icmpv6.echo.identifier") or "",
                   fget(layers, "icmpv6.echo.sequence_number") or "")
            _ping(state, kind == 128, key, src, dst, ts)
        elif kind == 3 and len(state.ping6_expired) < config.MAX_REQUEST_PAIRS:
            state.ping6_expired.add(dst)
        elif kind == 134:
            for name, routers in (("m", state.ra_managed), ("o", state.ra_other)):
                if fget(layers, "icmpv6.nd.ra.flag." + name) in ("1", "True", "true") and len(routers) < 50:
                    routers.add(src)
        return
    if "snmp" in chain:
        if fget(layers, "udp.dstport") == "161":
            pair = _slot(state.snmp, (src, dst), Counted)
            if pair is not None:
                pair.requests += 1
        elif fget(layers, "udp.srcport") == "161" and (dst, src) in state.snmp:
            state.snmp[(dst, src)].replies += 1
    elif "dhcpv6" in chain:
        kind = _int(fget(layers, "dhcpv6.msgtype"))
        xid = fget(layers, "dhcpv6.xid") or ""
        if kind in _DHCPV6_ASKS:
            txn = _slot(state.dhcpv6, (src, xid), Dhcpv6Txn)
            if txn is not None:
                txn.kinds.add(_DHCPV6_ASKS[kind])
                txn.attempts += 1
        elif kind in _DHCPV6_ANSWERS:
            if len(state.dhcpv6_servers) < 50:
                state.dhcpv6_servers.add(src)
            txn = state.dhcpv6.get((dst, xid))
            if txn is not None:
                txn.answered = True
    elif "bgp" in chain:
        _bgp(state, layers, src, dst)
    elif "smtp" in chain:
        _smtp(state, layers, src, dst)
    else:
        _sql(state, layers, chain, src, dst)
