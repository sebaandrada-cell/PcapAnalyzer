"""SYN never answered: no SYN-ACK and no RST. A firewall that drops instead of
rejecting, a host that is down or a route that goes nowhere.

The counterpart of tcp_syn_rst (which needs the RST). Attempts to the same
destination and port are one finding. A conversation counts once its SYN was
retried or the capture went on for a while after it; port scanners are left
to the port-scan detector, and IPv6 attempts later made over IPv4 to ipv6_fallback."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue
from ._scanners import scanning_sources
from .ipv6_fallback import fallback_cases
from ._util import conv_label


def _unanswered(conv, capture_end: float) -> bool:
    if conv.syn_ts is None or conv.synack_seen or conv.rst_ts is not None:
        return False
    if conv.payload_bytes or conv.bytes_rev:
        return False  # the other side spoke: not a dead SYN
    return (conv.syn_count >= config.SYN_UNANSWERED_MIN_SYNS
            or capture_end - conv.syn_ts >= config.SYN_UNANSWERED_MIN_WAIT_S)


def detect(state) -> List[Issue]:
    if state.last_ts is None:
        return []
    scanners = scanning_sources(state)
    # IPv6 attempts the client then made over IPv4 are ipv6_fallback's finding.
    fell_back = {conv.stream_id for _, conv, _ in fallback_cases(state)}
    groups: Dict[Tuple[str, int], list] = {}
    for conv in sorted(state.tcp_convs.values(), key=lambda c: c.stream_id):
        if conv.src in scanners or conv.stream_id in fell_back or not _unanswered(conv, state.last_ts):
            continue
        groups.setdefault((conv.dst, conv.dst_port), []).append(conv)

    issues: List[Issue] = []
    for (dst, port), convs in groups.items():
        first = convs[0]
        syns = sum(c.syn_count for c in convs)
        clients = sorted({c.src for c in convs})
        if len(convs) == 1:
            title = "SYN sin respuesta hacia %s:%d" % (dst, port)
            title_en = "SYN with no answer to %s:%d" % (dst, port)
            what = "La conexión %s envió %d SYN" % (conv_label(first), syns)
            what_en = "Connection %s sent %d SYN(s)" % (conv_label(first), syns)
        else:
            title = "Conexiones a %s:%d sin respuesta (%d)" % (dst, port, len(convs))
            title_en = "Connections to %s:%d with no answer (%d)" % (dst, port, len(convs))
            what = ("%d intentos de conexión desde %s enviaron %d SYN en total"
                    % (len(convs), ", ".join(clients[:3]), syns))
            what_en = ("%d connection attempts from %s sent %d SYNs in total"
                       % (len(convs), ", ".join(clients[:3]), syns))
        issues.append(Issue(
            id="tcp-syn-unanswered-%d" % first.stream_id,
            type="tcp_syn_unanswered",
            severity="warning",
            title=title,
            detail=(
                "%s y no recibió ni SYN-ACK ni RST. Lo habitual es un firewall que "
                "descarta en silencio en vez de rechazar, un equipo apagado o una ruta "
                "que no llega. Comprueba si el destino responde a ping y las reglas "
                "del firewall en el camino." % what
            ),
            title_en=title_en,
            detail_en=(
                "%s and got neither a SYN-ACK nor a RST. Usually a firewall that drops "
                "silently instead of rejecting, a host that is down or a route that "
                "goes nowhere. Check whether the destination answers ping and the "
                "firewall rules along the path." % what_en
            ),
            conversation="%s:%d" % (dst, port),
            evidence={
                "attempts": len(convs),
                "syns": syns,
                "dst": dst,
                "dst_port": port,
                "clients": clients[:10],
                "stream_ids": [c.stream_id for c in convs][:10],
            },
        ))
    return issues
