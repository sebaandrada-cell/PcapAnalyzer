"""Which tshark fields the agent may request.

Headers and metadata are always allowed. Fields that carry application
payload are only allowed once the user switched on "allow content" for the
session, because that data (and anything that looks like it) leaves the
machine towards the model API.
"""
from __future__ import annotations

import re
from typing import List, Tuple

ALLOWED_PREFIXES: Tuple[str, ...] = (
    # Frame metadata, field by field: "frame." as a whole would also admit
    # every field a new Wireshark adds there (5.0 added the sending process),
    # custom block copies (frame.cb_copy) and interface descriptions.
    "frame.number", "frame.time", "frame.time_utc", "frame.time_epoch", "frame.time_delta",
    "frame.time_delta_displayed", "frame.time_relative", "frame.time_relative_capture_start",
    "frame.time_invalid", "frame.ref_time", "frame.offset_shift", "frame.len", "frame.cap_len",
    "frame.len_lt_caplen", "frame.incomplete", "frame.protocols", "frame.encap_type",
    "frame.interface_id", "frame.interface_name", "frame.interface_queue", "frame.p2p_dir",
    "frame.marked", "frame.ignored", "frame.drop_count", "frame.packet_flags",
    "frame.packet_flags_direction", "frame.packet_flags_reception_type",
    "frame.packet_flags_fcs_length", "frame.packet_flags_crc_error",
    "eth.", "ip.", "ipv6.", "tcp.", "udp.", "icmp.", "icmpv6.", "arp.",
    "dns.", "http.request.", "http.response.", "http.host", "http.user_agent",
    "http.content_type", "http.content_length", "tls.handshake.", "tls.record.",
    "tls.alert_message", "dhcp.", "_ws.col.", "_ws.expert",
    # RADIUS / 802.1X headers only: never radius.User_Name, eap.identity or the
    # other attributes, which name users and devices.
    "radius.code", "radius.id", "radius.time", "radius.reqframe", "radius.rspframe",
    "radius.Error_Cause", "eap.code", "eap.type", "eap.desired_type", "eapol.type",
    # SIP and RTP headers only: method, status, CSeq and the RTP stream
    # counters. Never From/To/Contact/Call-ID, which carry numbers and users.
    "sip.Method", "sip.Status-Code", "sip.Status-Line", "sip.CSeq.method", "sip.resend",
    "rtp.ssrc", "rtp.seq", "rtp.timestamp", "rtp.p_type", "rtp.marker", "rtcp.pt",
    # 802.11 headers and radio data (monitor-mode captures); not the SSID,
    # which the Info column also repeats (see hide_wlan_names).
    "wlan.fc.", "wlan.ta", "wlan.ra", "wlan.sa", "wlan.da", "wlan.bssid",
    "wlan.fixed.reason_code", "wlan.fixed.status_code", "wlan_radio.",
    "wlan.fixed.auth.alg", "wlan.qbss.",
    # 4-way handshake message number and flags only: never the nonces, MIC or
    # key data, which allow an offline attack on the WPA passphrase.
    "wlan_rsna_eapol.keydes.msgnr", "wlan_rsna_eapol.keydes.key_info",
    # Certificate headers (validity, serial, algorithms, extensions, DNS names).
    # The names in the subject and issuer (x509sat) count as content: in a
    # client certificate they name a person or a device.
    "x509af.", "x509ce.",
)

# Prefix match: "data" also covers "data.data", "imf." covers every imf field.
CONTENT_FIELDS: Tuple[str, ...] = (
    "data", "tcp.payload", "tcp.segment_data", "tcp.reassembled.data", "tls.segment", "udp.payload", "http.file_data", "http.request.line",
    "http.response.line", "http.cookie", "http.authorization", "dns.txt", "smb",
    "smb2", "sip.msg_body", "ftp.request.arg", "imf.", "mime_multipart.",
    # URL query strings often carry tokens or session ids.
    "http.request.uri.query",
    # Free text people type into a capture (packet comments) and, from
    # Wireshark 5.0, the process that sent each packet: user name, executable
    # path and command line, which can carry passwords or tokens.
    "frame.comment", "frame.process", "frame.pcaplog.data",
    # Whole certificates and the names inside them (see ALLOWED_PREFIXES).
    "tls.handshake.certificate", "x509sat.", "x509ce.rfc822Name",
)

# Packet list columns that only repeat header data. Any other ``_ws.col.*``
# (e.g. the "User name" column Wireshark 5.0 fills from process information)
# counts as content.
HEADER_COLUMNS: Tuple[str, ...] = (
    "_ws.col.number", "_ws.col.cls_time", "_ws.col.def_src", "_ws.col.def_dst",
    "_ws.col.protocol", "_ws.col.packet_length", "_ws.col.info",
)
# Expert-info group under which Wireshark repeats packet comments verbatim.
COMMENT_EXPERT_GROUP = "Comment"
HIDDEN_COMMENT = "[hidden: packet comment; enable packet content to see it]"

# Protocols whose Info column shows login commands and their arguments
# (FTP "PASS x", IMAP "LOGIN user pass", SMTP "AUTH PLAIN ...") or, for SIP,
# the phone numbers and user names in the request URI.
SENSITIVE_INFO_PROTOCOLS: Tuple[str, ...] = ("ftp", "pop", "imap", "smtp", "telnet", "sip")
# Without the content switch the Info column is only shown for packets whose
# Info comes from one of these protocols (allowlist): link, network and
# transport layers, name resolution, TLS/QUIC handshakes, routing and
# redundancy, tunnels, RADIUS/EAP codes and RTP. Their Info line carries
# flags, codes, message types and names the AI can already read as fields.
# Any other protocol (SMB, LDAP, SNMP, syslog, databases, a new dissector)
# gets a placeholder: its Info line may quote file names, distinguished names,
# queries or log text. HTTP keeps its line with the URL query hidden, Wi-Fi
# with the network name hidden.
INFO_PROTOCOLS: Tuple[str, ...] = (
    "eth", "ethertype", "vlan", "llc", "sll", "null", "loop", "mpls", "ppp", "pppoed", "pppoes",
    "radiotap", "wlan_radio", "wlan", "wlan.mgt",
    "arp", "ip", "ipv6", "icmp", "icmpv6", "igmp", "tcp", "udp", "sctp",
    "dns", "mdns", "llmnr", "nbns", "dhcp", "dhcpv6", "ntp", "ssdp",
    "tls", "ssl", "dtls", "quic", "gquic", "ssh", "http", "http2", "ocsp",
    "stp", "lldp", "cdp", "lacp", "vrrp", "hsrp", "ospf", "bgp", "pim", "rip", "eigrp",
    "esp", "isakmp", "ike", "udpencap", "gre", "l2tp", "wg", "openvpn", "vxlan", "teredo",
    "radius", "eap", "eapol", "kerberos", "rtp", "rtcp", "stun", "classicstun",
)
# Layers that only hold a payload: the Info line comes from the protocol
# under them (TCP for "tcp:data", HTTP for "http:json"). Wireshark's own
# pseudo-layers (_ws.malformed, _ws.short...) are skipped too.
INFO_PAYLOAD_LAYERS: Tuple[str, ...] = (
    "data", "data-text-lines", "media", "json", "xml", "urlencoded-form", "mime_multipart",
    "png", "image-gif", "image-jfif",
)


def info_protocol(protocols: List[str]) -> str:
    """The protocol that wrote a packet's Info column, from its frame.protocols chain."""
    for name in reversed(protocols):
        if name and name not in INFO_PAYLOAD_LAYERS and not name.startswith("_ws."):
            return name
    return ""


# Fields whose value is a URL: the path is kept, the query is hidden.
URL_FIELDS: Tuple[str, ...] = ("http.request.uri", "http.request.full_uri")
_QUERY = re.compile(r"\?[^\s]*")


def strip_query(text: str) -> str:
    """Hide every URL query string in ``text``, keeping the path."""
    return _QUERY.sub("?[query hidden]", text)


# Wi-Fi network names in the Info column of beacons, probes and
# (re)association requests: ", SSID=..." and, for mesh networks, ", MESHID=...".
# The SSID element itself (wlan.ssid) is content; its Info copy must be too.
# Wireshark appends them last and an SSID may hold commas, quotes or "|", so
# everything from the first name to the end of the line is hidden.
WLAN_NAME_KEYS: Tuple[str, ...] = ("SSID", "MESHID")
_WLAN_NAME = re.compile(r"\b(%s)=" % "|".join(WLAN_NAME_KEYS))
# What Wireshark prints for a probe that asks for any network: no name in it.
_WILDCARD_SSID = "Wildcard (Broadcast)"
HIDDEN_WLAN_NAME = "[hidden: Wi-Fi network name; enable packet content to see it]"


def hide_wlan_names(text: str) -> str:
    """Hide the Wi-Fi network names (SSID, mesh ID) in an Info column value."""
    match = _WLAN_NAME.search(text)
    if not match:
        return text
    head, rest = text[:match.end()], text[match.end():]
    if match.group(1) == "SSID" and rest.startswith(_WILDCARD_SSID):
        tail = rest[len(_WILDCARD_SSID):]
        if not tail:
            return text
        if tail.startswith(", MESHID="):
            return head + _WILDCARD_SSID + ", MESHID=" + HIDDEN_WLAN_NAME
    return head + HIDDEN_WLAN_NAME


# Wireshark field names may contain hyphens (sip.Status-Code).
_FIELD_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")


def _matches(name: str, entries: Tuple[str, ...]) -> bool:
    """Whether ``name`` is one of ``entries`` or a field under one of them.

    An entry ending in "." covers its whole protocol or subtree. Any other is
    a field name, matched whole or with its subfields: "wlan.ta" covers
    "wlan.ta" but not "wlan.tag.data" (raw information elements), "data"
    covers "data.data" but not "dataxyz".
    """
    return any(name.startswith(e) if e.endswith(".") else (name == e or name.startswith(e + "."))
               for e in entries)


def _is_content(name: str) -> bool:
    if (name == "_ws.col" or name.startswith("_ws.col.")) and name not in HEADER_COLUMNS:
        return True
    return _matches(name, CONTENT_FIELDS)


def check_fields(fields: List[str], content_allowed: bool) -> List[str]:
    """Return the field names that must be rejected."""
    rejected = []
    for name in fields:
        if not _FIELD_NAME.match(name):
            rejected.append(name)
        elif _is_content(name):
            if not content_allowed:
                rejected.append(name)
        elif not _matches(name, ALLOWED_PREFIXES):
            rejected.append(name)
    return rejected


# ---- display filters with the content switch off ------------------------------
# A filter is an oracle: "does any packet match?" can reveal content one byte
# at a time (frame contains "P", data == 50:41...). Without the switch a filter
# may only use header fields from the allowlist, never byte-level operators.

# Header fields useful for tunnel and protocol troubleshooting that may appear
# in filters (not returned as values unless they are also in ALLOWED_PREFIXES).
FILTER_EXTRA_PREFIXES: Tuple[str, ...] = (
    "esp.", "isakmp.", "ike.", "wg.", "openvpn.", "gre.", "l2tp.", "teredo.", "vxlan.",
    "ftp.request.command", "ftp.response.code", "smb2.cmd", "smb.cmd",
)
# _ws.expert.message repeats packet comments, so comparing it is an oracle too.
_FILTER_BLOCKED: Tuple[str, ...] = URL_FIELDS + ("_ws.col.", "_ws.expert.message")
_QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_CONTENT_OPERATORS = re.compile(r"\b(contains|matches)\b|~|\[", re.IGNORECASE)
_DOTTED = re.compile(r"(?<![\w.:])([A-Za-z_][\w-]*(?:\.[\w-]+)+)")
_BARE_COMPARED = re.compile(
    r"(?<![\w.:$])([A-Za-z_][\w-]*)\s*(===|!==|==|!=|<=|>=|<|>|\b(?:eq|ne|gt|lt|ge|le|in)\b)",
    re.IGNORECASE,
)
_KEYWORDS = {"and", "or", "not", "xor", "true", "false"}


def check_filter(display_filter: str, content_allowed: bool) -> "str | None":
    """Why ``display_filter`` is not allowed without the content switch, or None."""
    if content_allowed:
        return None
    text = _QUOTED.sub('""', display_filter)
    if _CONTENT_OPERATORS.search(text):
        return "byte-level operators (contains, matches, ~, slices) need packet content"
    for name in _DOTTED.findall(text):
        if _is_content(name) or name.startswith(_FILTER_BLOCKED):
            return "field %s needs packet content" % name
        if not _matches(name, ALLOWED_PREFIXES + FILTER_EXTRA_PREFIXES):
            return "field %s is not a header field" % name
    for name, _ in _BARE_COMPARED.findall(text):
        if name.lower() not in _KEYWORDS:
            return "comparing protocol %s compares its raw bytes" % name
    return None


_REDACTED = "[removed: the user turned packet content off]"


# Results that are redacted with the switch off but shown whole with it on:
# turning the switch off must drop them from the history too.
_REDACTED_WHEN_OFF: Tuple[str, ...] = URL_FIELDS + ("_ws.col.info", "_ws.expert.message")


def _shows_content(name: str, tool_input: dict) -> bool:
    if name in ("follow_stream", "capture_overview"):
        return True
    if name == "statistics" and tool_input.get("kind") == "expert":
        return True
    fields = [str(f) for f in tool_input.get("fields") or []]
    if name == "filter_packets" and any(_is_content(f) or f in _REDACTED_WHEN_OFF for f in fields):
        return True
    flt = tool_input.get("display_filter")
    return name in ("filter_packets", "statistics") and bool(flt) and check_filter(str(flt), False) is not None


def redact_content_history(messages: List[dict]) -> List[dict]:
    """Copy of ``messages`` where results that carried packet content are replaced."""
    hidden = {
        block.get("id")
        for message in messages if message.get("role") == "assistant" and isinstance(message.get("content"), list)
        for block in message["content"]
        if isinstance(block, dict) and block.get("type") == "tool_use"
        and _shows_content(str(block.get("name")), block.get("input") or {})
    }
    cleaned = []
    for message in messages:
        content = message.get("content")
        if isinstance(content, list) and any(
                isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in hidden
                for b in content):
            content = [dict(b, content=_REDACTED)
                       if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") in hidden
                       else b for b in content]
            message = dict(message, content=content)
        cleaned.append(message)
    return cleaned
