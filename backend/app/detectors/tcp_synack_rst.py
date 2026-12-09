"""The client resets the SYN-ACK: the server answered, but the side that sent
the SYN closed the connection with a RST before sending any data.

Typical causes: an application connect timeout shorter than the round trip
(the answer arrives after the client gave up), or the client no longer knows
the connection (asymmetric routing, NAT or a stateful firewall that never saw
the SYN). Half-open port scans do the same on purpose, so scanners are left out."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue
from ._scanners import scanning_sources
from ._util import conv_label


def detect(state) -> List[Issue]:
    scanners = scanning_sources(state)
    groups: Dict[Tuple[str, int], list] = {}
    for conv in sorted(state.tcp_convs.values(), key=lambda c: c.stream_id):
        if (conv.client_rst_ts is None or conv.syn_ts is None or conv.synack_ts is None
                or conv.src in scanners):
            continue
        if conv.client_rst_ts - conv.synack_ts > config.SYNACK_RST_MAX_DELAY_S:
            continue
        groups.setdefault((conv.dst, conv.dst_port), []).append(conv)

    issues: List[Issue] = []
    for (dst, port), convs in groups.items():
        first = convs[0]
        rtts = [(c.synack_ts - c.syn_ts) * 1000 for c in convs]
        clients = sorted({c.src for c in convs})
        if len(convs) == 1:
            title = "El cliente cortó la conexión a %s:%d tras el SYN-ACK" % (dst, port)
            title_en = "The client reset the connection to %s:%d after the SYN-ACK" % (dst, port)
            what = ("En la conexión %s el servidor contestó al SYN en %.1f ms y el "
                    "cliente respondió con un RST" % (conv_label(first), rtts[0]))
            what_en = ("In connection %s the server answered the SYN in %.1f ms and "
                       "the client replied with a RST" % (conv_label(first), rtts[0]))
        else:
            title = ("Clientes que cortan las conexiones a %s:%d tras el SYN-ACK (%d)"
                     % (dst, port, len(convs)))
            title_en = ("Clients resetting connections to %s:%d after the SYN-ACK (%d)"
                        % (dst, port, len(convs)))
            what = ("En %d conexiones desde %s el servidor contestó al SYN (entre %.1f y "
                    "%.1f ms) y el cliente respondió con un RST"
                    % (len(convs), ", ".join(clients[:3]), min(rtts), max(rtts)))
            what_en = ("In %d connections from %s the server answered the SYN (in %.1f "
                       "to %.1f ms) and the client replied with a RST"
                       % (len(convs), ", ".join(clients[:3]), min(rtts), max(rtts)))
        issues.append(Issue(
            id="tcp-synack-rst-%d" % first.stream_id,
            type="tcp_synack_rst",
            severity="warning",
            title=title,
            detail=(
                "%s, sin llegar a enviar datos. El servidor y la red funcionan: el "
                "cliente ya se había rendido. Suele ser un tiempo de espera de "
                "conexión de la aplicación más corto que ese tiempo de ida y vuelta, o "
                "un camino asimétrico, NAT o firewall por el que el cliente no reconoce "
                "la respuesta." % what
            ),
            title_en=title_en,
            detail_en=(
                "%s, without sending any data. The server and the network work: the "
                "client had already given up. Usually an application connect timeout "
                "shorter than that round trip, or an asymmetric path, NAT or firewall "
                "that keeps the client from recognising the answer." % what_en
            ),
            conversation="%s:%d" % (dst, port),
            evidence={
                "attempts": len(convs),
                "dst": dst,
                "dst_port": port,
                "clients": clients[:10],
                "stream_ids": [c.stream_id for c in convs][:10],
                "min_syn_to_synack_ms": round(min(rtts), 3),
                "max_syn_to_synack_ms": round(max(rtts), 3),
            },
        ))
    return issues
