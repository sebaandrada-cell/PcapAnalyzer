"""Routing loop: the same packet crosses the capture point again and again,
one or two hops lower in TTL each lap, until the TTL runs out.

Seen as copies of one packet (same identity as the capture-duplicate check)
whose TTL keeps dropping. Two copies with TTL n and n-1 are a router capturing
on both interfaces, so at least ``ROUTING_LOOP_MIN_COPIES`` copies are needed."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    loops = sorted(state.stability.loops.items(), key=lambda item: -item[1][0])
    for (src, dst), (packets, max_copies, min_ttl) in loops[:20]:
        critical = packets >= config.ROUTING_LOOP_CRIT_PACKETS
        issues.append(Issue(
            id="routing-loop-%s-%s" % (src, dst),
            type="routing_loop",
            severity="critical" if critical else "warning",
            title="Bucle de enrutamiento: %s → %s" % (src, dst),
            detail=(
                "%d paquete(s) de %s hacia %s pasan varias veces por el punto de captura "
                "con el TTL cada vez menor (hasta %d copias, TTL mínimo %d): el tráfico "
                "da vueltas entre routers hasta agotar el TTL. Suele ser una ruta estática "
                "o por defecto que apunta de vuelta al router anterior. Sigue el camino con "
                "traceroute hacia %s y revisa las tablas de rutas de los saltos que se "
                "repiten. Si la calidad de captura avisa de tramas duplicadas, pueden ser "
                "estas vueltas." % (packets, src, dst, max_copies, min_ttl, dst)
            ),
            title_en="Routing loop: %s → %s" % (src, dst),
            detail_en=(
                "%d packet(s) from %s to %s cross the capture point several times with a "
                "lower TTL each time (up to %d copies, lowest TTL %d): traffic goes round "
                "between routers until the TTL runs out. It is usually a static or default "
                "route pointing back to the previous router. Trace the path to %s and check "
                "the routing tables of the hops that repeat. If capture quality reports "
                "duplicated frames, they may be these laps." % (packets, src, dst, max_copies, min_ttl, dst)
            ),
            evidence={"src": src, "dst": dst, "packets": packets,
                      "max_copies": max_copies, "min_ttl": min_ttl},
        ))
    return issues
