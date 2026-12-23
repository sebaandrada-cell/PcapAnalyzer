"""Slow TCP handshakes (high SYN -> SYN-ACK RTT).

Several slow connections to the same server and port are one finding."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue
from ._util import conv_label


def _many(dst: str, port: int, slow: list) -> Issue:
    slowest = max(rtt for _, rtt in slow) * 1000
    average = sum(rtt for _, rtt in slow) / len(slow) * 1000
    clients = sorted({conv.src for conv, _ in slow})
    first = slow[0][0]
    threshold = config.TCP_HANDSHAKE_SLOW_S * 1000
    return Issue(
        id="tcp-slow-handshake-%d" % first.stream_id,
        type="tcp_slow_handshake",
        severity="warning",
        title="Handshakes TCP lentos hacia %s:%d (%d, hasta %.0f ms)" % (dst, port, len(slow), slowest),
        detail=(
            "%d conexiones a %s:%d desde %s tardaron más de %.0f ms entre SYN y SYN-ACK: "
            "%.0f ms de media y %.0f ms la peor. Indica alta latencia de red o un servidor "
            "sobrecargado." % (len(slow), dst, port, ", ".join(clients[:3]), threshold, average, slowest)
        ),
        title_en="Slow TCP handshakes to %s:%d (%d, up to %.0f ms)" % (dst, port, len(slow), slowest),
        detail_en=(
            "%d connections to %s:%d from %s took more than %.0f ms between SYN and SYN-ACK: "
            "%.0f ms on average and %.0f ms the worst. Indicates high network latency or an "
            "overloaded server." % (len(slow), dst, port, ", ".join(clients[:3]), threshold, average, slowest)
        ),
        conversation="%s:%d" % (dst, port),
        evidence={
            "connections": len(slow),
            "dst": dst,
            "dst_port": port,
            "clients": clients[:10],
            "stream_ids": [conv.stream_id for conv, _ in slow][:10],
            "handshake_rtt_ms": round(slowest, 1),
        },
    )


def detect(state) -> List[Issue]:
    groups: Dict[Tuple[str, int], list] = {}
    for conv in state.tcp_convs.values():
        if conv.syn_ts is None or conv.synack_ts is None:
            continue
        rtt = conv.synack_ts - conv.syn_ts
        if rtt > config.TCP_HANDSHAKE_SLOW_S:
            groups.setdefault((conv.dst, conv.dst_port), []).append((conv, rtt))

    issues: List[Issue] = []
    for (dst, port), slow in groups.items():
        if len(slow) > 1:
            issues.append(_many(dst, port, slow))
            continue
        conv, rtt = slow[0]
        issues.append(
            Issue(
                id="tcp-slow-handshake-%d" % conv.stream_id,
                type="tcp_slow_handshake",
                severity="warning",
                title="Handshake TCP lento (%.0f ms)" % (rtt * 1000),
                detail=(
                    "La conexión %s tardó %.0f ms entre SYN y SYN-ACK (umbral: "
                    "%.0f ms). Indica alta latencia de red o un servidor "
                    "sobrecargado." % (conv_label(conv), rtt * 1000,
                                       config.TCP_HANDSHAKE_SLOW_S * 1000)
                ),
                title_en="Slow TCP handshake (%.0f ms)" % (rtt * 1000),
                detail_en=(
                    "Connection %s took %.0f ms between SYN and SYN-ACK "
                    "(threshold: %.0f ms). Indicates high network latency or an "
                    "overloaded server." % (conv_label(conv), rtt * 1000,
                                            config.TCP_HANDSHAKE_SLOW_S * 1000)
                ),
                conversation=conv_label(conv),
                evidence={"stream_id": conv.stream_id,
                          "handshake_rtt_ms": round(rtt * 1000, 1)},
            )
        )
    return issues
