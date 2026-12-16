"""Asymmetric routing seen from the capture: for some remote hosts only one
direction of their TCP conversations goes through the capture point, while
the rest of the traffic is seen both ways.

A stateful firewall on only one of the two paths drops that traffic (it never
saw the SYN, or never sees the answer): FortiGate unless ``asymroute`` is on,
Palo Alto as "TCP non-SYN first packet". When most of the capture is one-way
the capture point is to blame instead, and analysis/quality.py says so."""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue


def _one_way(conv) -> bool:
    # Same test as analysis/quality.py: one side acknowledges data the capture never saw.
    return ((conv.bytes_rev == 0 and conv.fwd_acks_unseen)
            or (conv.bytes_fwd == 0 and conv.rev_acks_unseen))


def detect(state) -> List[Issue]:
    relevant = [c for c in state.tcp_convs.values()
                if c.packets >= config.QUALITY_MIN_CONV_PACKETS and c.ack_seen]
    if not relevant:
        return []
    one_way = [c for c in relevant if _one_way(c)]
    two_way = [c for c in relevant if c.bytes_fwd and c.bytes_rev]
    if not one_way or not two_way:
        return []
    # Mostly one-way: the capture point, not the routing (quality note).
    if 100.0 * len(one_way) / len(relevant) >= config.QUALITY_ONE_WAY_WARN_PCT:
        return []

    by_host: Dict[str, list] = {}
    for conv in one_way:
        # The host whose packets are missing is the one whose return path differs.
        missing = conv.dst if conv.bytes_rev == 0 else conv.src
        by_host.setdefault(missing, []).append(conv)
    hosts = sorted((h for h, convs in by_host.items() if len(convs) >= config.ASYM_MIN_CONVS),
                   key=lambda h: (-len(by_host[h]), h))
    if not hosts:
        return []
    count = sum(len(by_host[h]) for h in hosts)
    shown = ", ".join("%s (%d)" % (h, len(by_host[h])) for h in hosts[:5])
    streams = sorted(c.stream_id for h in hosts for c in by_host[h])
    return [Issue(
        id="asymmetric-route",
        type="asymmetric_route",
        severity="warning",
        title="Ruta asimétrica: %d conversación(es) se ven en un solo sentido" % count,
        detail=("Con %s solo pasa por el punto de captura un sentido del tráfico, mientras "
                "que otras %d conversaciones se ven completas. La ida y la vuelta van por "
                "caminos distintos. Un firewall con estado que solo esté en uno de los dos "
                "caminos descarta ese tráfico: en FortiGate, salvo que «asymroute» esté "
                "activado; en Palo Alto aparece como «TCP non-SYN first packet». Revisa las "
                "rutas de vuelta de esos equipos (puerta de enlace, rutas estáticas, ECMP)."
                % (shown, len(two_way))),
        title_en="Asymmetric route: %d conversation(s) seen in one direction only" % count,
        detail_en=("With %s only one direction of the traffic crosses the capture point, "
                   "while %d other conversations are seen both ways. Outbound and return "
                   "take different paths. A stateful firewall on only one of them drops "
                   "that traffic: FortiGate unless \"asymroute\" is on; on Palo Alto it shows "
                   "as \"TCP non-SYN first packet\". Check the return routes of those hosts "
                   "(default gateway, static routes, ECMP)." % (shown, len(two_way))),
        conversation=hosts[0],
        evidence={
            "hosts": hosts[:10],
            "one_way_conversations": count,
            "two_way_conversations": len(two_way),
            "stream_ids": streams[:10],
        },
    )]
