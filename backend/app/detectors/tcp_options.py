"""TCP options one side never offers: window scaling and selective ACKs.

Both only work when the SYN and the SYN-ACK carry them. Without window scaling
a direction moves at most 64 KB per round trip, whatever the link; without SACK
every loss costs more. Reported only when the conversation pays for it."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .. import config
from ..models import Issue
from ._util import conv_label

_MAX_STREAMS = 10
_MAX_WINDOW = 65535


def _rtt(conv) -> Optional[float]:
    if conv.initial_rtt:
        return conv.initial_rtt
    if conv.syn_ts is not None and conv.synack_ts is not None:
        return conv.synack_ts - conv.syn_ts
    return None


def _missing_side(client: Optional[bool], server: Optional[bool]) -> Optional[str]:
    """Which handshake packet lacks the option; None when both have it or one was not seen."""
    if client is None or server is None or (client and server):
        return None
    return "client" if not client else "server"


def _who(side: str) -> Tuple[str, str]:
    if side == "server":
        return ("el cliente la ofreció y la respuesta (SYN-ACK) no la trae: el servidor la tiene "
                "desactivada o un equipo intermedio la quitó",
                "the client offered it and the answer (SYN-ACK) does not carry it: the server has "
                "it turned off or a device on the path removed it")
    return ("el cliente no la ofreció en su SYN: la tiene desactivada o un equipo intermedio la quitó",
            "the client did not offer it in its SYN: it has it turned off or a device on the path "
            "removed it")


def detect(state) -> List[Issue]:
    scaling: Dict[Tuple[str, int, str], list] = {}
    sack: list = []
    for conv in state.tcp_convs.values():
        side = _missing_side(conv.wscale_client, conv.wscale_server)
        rtt = _rtt(conv)
        if side and rtt and conv.payload_bytes >= config.TCPOPT_MIN_BYTES:
            ceiling = _MAX_WINDOW * 8 / rtt / 1e6
            if ceiling <= config.TCPOPT_CEILING_MBPS:
                scaling.setdefault((conv.dst, conv.dst_port, side), []).append((conv, rtt, ceiling))
        if _missing_side(conv.sack_client, conv.sack_server) and conv.retransmissions >= config.TCPOPT_SACK_MIN_RETRANS:
            sack.append(conv)

    issues: List[Issue] = []
    for (server, port, side), found in sorted(scaling.items()):
        _, rtt, ceiling = min(found, key=lambda item: item[2])
        es, en = _who(side)
        issues.append(Issue(
            id="tcp-no-window-scaling-%d" % len(issues),
            type="tcp_no_window_scaling",
            severity="warning",
            title="Velocidad limitada: falta window scaling con %s:%d" % (server, port),
            detail=(
                "%d conversación(es) con %s:%d no usan window scaling: %s. Sin esa opción solo "
                "caben 64 KB en vuelo, y con %.0f ms de ida y vuelta eso da un máximo de unos "
                "%.1f Mbit/s por conversación, aunque la línea sea más rápida."
                % (len(found), server, port, es, rtt * 1000, ceiling)),
            title_en="Throughput capped: no window scaling with %s:%d" % (server, port),
            detail_en=(
                "%d conversation(s) with %s:%d do not use window scaling: %s. Without it only "
                "64 KB fit in flight, and with a %.0f ms round trip that is about %.1f Mbit/s "
                "per conversation at most, however fast the line is."
                % (len(found), server, port, en, rtt * 1000, ceiling)),
            conversation=conv_label(found[0][0]),
            evidence={
                "server": server, "port": port, "missing_in": side,
                "rtt_ms": round(rtt * 1000, 1), "ceiling_mbps": round(ceiling, 1),
                "conversations": len(found),
                "stream_ids": [conv.stream_id for conv, _, _ in found[:_MAX_STREAMS]],
            },
        ))
    if sack:
        # One finding for the whole capture: SACK is context for the losses, not a cause.
        sack.sort(key=lambda conv: -conv.retransmissions)
        retransmissions = sum(conv.retransmissions for conv in sack)
        issues.append(Issue(
            id="tcp-no-sack",
            type="tcp_no_sack",
            severity="info",
            title="Conexiones con pérdidas y sin SACK",
            detail=(
                "%d conversación(es) con retransmisiones (%d en total) no usan SACK porque uno de "
                "los extremos no ofrece la opción, o un equipo intermedio la quita. Sin SACK el "
                "emisor no sabe qué trozo falta y tarda más en recuperarse. La causa de fondo "
                "sigue siendo la pérdida de paquetes. Ejemplo: %s."
                % (len(sack), retransmissions, conv_label(sack[0]))),
            title_en="Connections with losses and no SACK",
            detail_en=(
                "%d conversation(s) with retransmissions (%d in all) do not use SACK because one "
                "end does not offer the option, or a device on the path removes it. Without SACK "
                "the sender cannot tell which piece is missing and takes longer to recover. The "
                "root cause is still the packet loss. Example: %s."
                % (len(sack), retransmissions, conv_label(sack[0]))),
            conversation=conv_label(sack[0]),
            evidence={
                "retransmissions": retransmissions, "conversations": len(sack),
                "stream_ids": [conv.stream_id for conv in sack[:_MAX_STREAMS]],
            },
        ))
    return issues
