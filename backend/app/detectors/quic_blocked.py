"""QUIC (HTTP/3) blocked: UDP 443 sent and never answered.

Browsers try QUIC first and fall back to TCP when it gets no answer. Many
firewalls block QUIC on purpose so that web filtering and SSL inspection see
the traffic (FortiGate and Palo Alto both recommend it); then the finding is
informational. Without a TCP fallback the site does not load at all."""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue

_QUIC_PORT = 443


def _fallbacks(state, client: str, server: str, since: float) -> int:
    window_end = since + config.QUIC_FALLBACK_WINDOW_S
    return sum(
        1 for conv in state.tcp_convs.values()
        if conv.src == client and conv.dst == server and conv.dst_port == _QUIC_PORT
        and since - 1.0 <= conv.first_ts <= window_end
    )


def detect(state) -> List[Issue]:
    blocked: Dict[str, Dict[str, object]] = {}  # server -> summary
    for conv in sorted(state.udp_convs.values(), key=lambda c: c.stream_id):
        if conv.dst_port != _QUIC_PORT or conv.bytes_rev:
            continue
        if conv.packets < config.QUIC_MIN_UNANSWERED:
            continue
        entry = blocked.setdefault(conv.dst, {
            "clients": set(), "datagrams": 0, "fallback": 0, "first": conv.first_ts,
            "stream_ids": [],
        })
        entry["clients"].add(conv.src)
        entry["datagrams"] += conv.packets
        entry["fallback"] += _fallbacks(state, conv.src, conv.dst, conv.first_ts)
        entry["stream_ids"].append(conv.stream_id)
    if not blocked:
        return []

    servers = sorted(blocked)
    with_fallback = [s for s in servers if blocked[s]["fallback"]]
    without = [s for s in servers if not blocked[s]["fallback"]]
    names = {s: state.resolved.get(s) for s in servers}
    shown = ", ".join("%s (%s)" % (s, names[s]) if names[s] else s for s in servers[:4])
    datagrams = sum(blocked[s]["datagrams"] for s in servers)
    severity = "warning" if without else "info"
    if without:
        tail_es = ("%d servidor(es) no tienen conexión TCP alternativa en la captura: "
                   "si el navegador no cae a TCP, la web no carga." % len(without))
        tail_en = ("%d server(s) show no TCP fallback in the capture: if the browser "
                   "does not fall back to TCP, the site does not load." % len(without))
    else:
        tail_es = ("El cliente cae a TCP 443 y la web funciona; solo se nota en la primera "
                   "carga. Si el bloqueo es intencionado (para filtrar o inspeccionar SSL), "
                   "no hay nada que arreglar.")
        tail_en = ("The client falls back to TCP 443 and the site works; it only shows on "
                   "the first load. If the block is on purpose (for web filtering or SSL "
                   "inspection) there is nothing to fix.")
    return [Issue(
        id="quic-blocked",
        type="quic_blocked",
        severity=severity,
        title="QUIC (HTTP/3) bloqueado hacia %d servidor(es)" % len(servers),
        detail=("%d datagramas UDP 443 a %s no recibieron respuesta. Algo en el camino "
                "bloquea QUIC: un firewall con la aplicación «quic» denegada o un "
                "proveedor que filtra UDP. %s" % (datagrams, shown, tail_es)),
        title_en="QUIC (HTTP/3) blocked to %d server(s)" % len(servers),
        detail_en=("%d UDP 443 datagrams to %s got no answer. Something on the path "
                   "blocks QUIC: a firewall denying the \"quic\" application or a provider "
                   "filtering UDP. %s" % (datagrams, shown, tail_en)),
        conversation=servers[0],
        evidence={
            "servers": servers[:10],
            "server_names": [names[s] for s in servers[:10] if names[s]],
            "datagrams": datagrams,
            "fallback_servers": with_fallback[:10],
            "no_fallback_servers": without[:10],
            "clients": sorted({c for s in servers for c in blocked[s]["clients"]})[:10],
            "udp_stream_ids": [i for s in servers for i in blocked[s]["stream_ids"]][:10],
        },
    )]
