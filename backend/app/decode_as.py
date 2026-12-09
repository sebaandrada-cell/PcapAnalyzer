"""User "Decode As" rules: dissect a service that runs on an unusual port.

A RADIUS server on 1645 or an HTTP API on 8081 is not dissected by tshark, so
its detectors never see it. tshark's ``-d tcp.port==8081,http`` fixes that.
The rules come from the upload form, so they are parsed into a fixed shape
(layer, one port, a protocol from a short list) and rebuilt from those parts:
nothing the user typed reaches the tshark command line verbatim.
"""
from __future__ import annotations

import re
from typing import Iterable, List, Optional

from . import config
from .i18n import tr

# Protocols that tshark accepts as a "Decode As" target for each layer (checked
# with tshark 4.2 and 4.6, see tests/test_decode_as.py). ISAKMP is left out on
# purpose: Wireshark 5.0 renamed it to IKE. The frontend keeps the same list in
# frontend/src/decodeAs.ts.
DECODE_AS_PROTOCOLS = {
    "tcp": (
        "http", "http2", "tls", "ssh", "ftp", "smtp", "imap", "pop", "ldap",
        "kerberos", "sip", "dns", "nbss", "mqtt", "rtsp", "diameter", "mysql",
        "pgsql", "tds", "telnet", "bgp", "syslog", "openvpn",
    ),
    "udp": (
        "dns", "radius", "sip", "kerberos", "snmp", "syslog", "ntp", "tftp",
        "dhcp", "quic", "diameter", "openvpn", "stun", "rtp",
    ),
}

_RULE = re.compile(r"^(tcp|udp)\.port==([0-9]{1,5}),([a-z0-9]{1,16})$")


class DecodeAsError(ValueError):
    """A rule is not valid; the message is safe to show the user."""


def normalize_rule(raw: str) -> str:
    """Return the canonical ``layer.port==N,proto`` form or raise DecodeAsError."""
    text = re.sub(r"\s+", "", str(raw or "")).lower()
    match = _RULE.match(text) if len(text) <= 40 else None
    if match is None:
        raise DecodeAsError(tr(
            "Regla «Decode As» no válida. Usa el formato tcp.port==8081,http.",
            "Invalid Decode As rule. Use the form tcp.port==8081,http.",
        ))
    layer, port_text, proto = match.group(1), match.group(2), match.group(3)
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise DecodeAsError(tr(
            "Regla «Decode As» no válida: el puerto debe estar entre 1 y 65535.",
            "Invalid Decode As rule: the port must be between 1 and 65535.",
        ))
    if proto not in DECODE_AS_PROTOCOLS[layer]:
        raise DecodeAsError(tr(
            "Regla «Decode As» no válida: %s no se puede usar sobre %s.",
            "Invalid Decode As rule: %s cannot be used over %s.",
        ) % (proto, layer.upper()))
    return "%s.port==%d,%s" % (layer, port, proto)


def parse_rules(raws: Optional[Iterable[str]]) -> List[str]:
    """Validate the rules of one upload: canonical, without repeats, capped."""
    rules: List[str] = []
    seen_ports = set()
    for raw in raws or ():
        if not str(raw or "").strip():
            continue
        rule = normalize_rule(raw)
        port = rule.split(",", 1)[0]
        if port in seen_ports:
            if rule in rules:
                continue
            raise DecodeAsError(tr(
                "Reglas «Decode As» contradictorias: %s aparece con dos protocolos.",
                "Conflicting Decode As rules: %s appears with two protocols.",
            ) % port)
        seen_ports.add(port)
        rules.append(rule)
    if len(rules) > config.MAX_DECODE_AS_RULES:
        raise DecodeAsError(tr(
            "Demasiadas reglas «Decode As» (máximo %d).",
            "Too many Decode As rules (maximum %d).",
        ) % config.MAX_DECODE_AS_RULES)
    return rules


def decode_as_args(rules: Optional[Iterable[str]]) -> List[str]:
    """tshark arguments for already validated rules (re-checked, never trusted)."""
    args: List[str] = []
    for rule in parse_rules(rules):
        args += ["-d", rule]
    return args
