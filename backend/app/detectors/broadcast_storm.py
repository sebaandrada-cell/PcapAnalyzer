"""Broadcast storm: a sustained rate of broadcast frames other than ARP.

Every host of the VLAN has to process them. When most are copies of the same
frame, the cause is a layer-2 loop; when they are all different, one host is
shouting.
"""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    bursts = state.bursts
    loud = [n for n in bursts.broadcast_per_second.values() if n >= config.BROADCAST_STORM_PPS]
    if len(loud) < config.BROADCAST_STORM_MIN_SECONDS:
        return []
    total = sum(bursts.broadcast_per_second.values())
    senders = sorted(bursts.broadcast_senders.items(), key=lambda kv: (-kv[1], kv[0]))
    repeated = bursts.broadcast_repeated / total
    loop = repeated >= config.BROADCAST_LOOP_SHARE
    share = round(100.0 * senders[0][1] / total)
    if loop:
        why_es = ("El %d %% son copias de una trama ya vista: es lo que hace un bucle entre switches. Busca "
                  "un cable que une dos puertos de la misma red y revisa que spanning tree esté activo."
                  % round(100 * repeated))
        why_en = ("%d%% are copies of a frame already seen: that is what a loop between switches does. Look "
                  "for a cable joining two ports of the same network and check that spanning tree is on."
                  % round(100 * repeated))
    else:
        why_es = ("Las tramas son distintas entre sí, así que no parece un bucle. El %d %% sale de %s: "
                  "mira qué hace ese equipo." % (share, senders[0][0]))
        why_en = ("The frames differ from each other, so it does not look like a loop. %d%% come from %s: "
                  "find out what that host is doing." % (share, senders[0][0]))
    return [Issue(
        id="broadcast-storm-0",
        type="broadcast_storm",
        severity="critical" if loop else "warning",
        title="Tormenta de broadcast: hasta %d tramas por segundo" % max(loud),
        detail="Durante %d segundos hubo %d o más tramas de broadcast por segundo, que todos los equipos de "
               "la VLAN tienen que leer. %s" % (len(loud), config.BROADCAST_STORM_PPS, why_es),
        title_en="Broadcast storm: up to %d frames per second" % max(loud),
        detail_en="For %d seconds there were %d or more broadcast frames per second, which every host on the "
                  "VLAN has to read. %s" % (len(loud), config.BROADCAST_STORM_PPS, why_en),
        evidence={"frames": total, "peak_per_s": max(loud), "seconds_over_threshold": len(loud),
                  "threshold_per_s": config.BROADCAST_STORM_PPS, "repeated_pct": round(100 * repeated, 1),
                  "top_senders": [{"mac": mac, "frames": n} for mac, n in senders[:5]]},
    )]
