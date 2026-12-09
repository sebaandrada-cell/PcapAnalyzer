"""Spanning Tree topology changes (TCN BPDUs or the Topology Change flag).

During a change every switch ages its MAC table out in seconds: traffic is
flooded and connections can stall briefly. One change is normal (a cable or a
device plugged in); repeated changes usually mean an access port that flaps
or lacks PortFast / edge configuration."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    stp = state.stability.stp
    episodes = stp.episodes.count
    if episodes == 0:
        return []
    warning = episodes >= config.STP_TC_WARN_EPISODES
    senders = ", ".join(sorted(stp.senders)[:5]) or "?"
    span = (stp.episodes.last_ts or 0.0) - (stp.episodes.first_ts or 0.0)
    return [Issue(
        id="stp-topology-change",
        type="stp_topology_change",
        severity="warning" if warning else "info",
        title=("Cambios de topología de Spanning Tree repetidos (%d)" if warning
               else "Cambio de topología de Spanning Tree (%d)") % episodes,
        detail=(
            "Se ven %d cambio(s) de topología STP en %.0f s (%d BPDU de notificación y %d "
            "con el indicador Topology Change), anunciados por: %s. En cada cambio los "
            "switches vacían su tabla de MAC en segundos, inundan el tráfico y puede "
            "haber cortes breves. %s"
            % (episodes, span, stp.tcn, stp.tc_flags, senders,
               "Si se repite, busca el puerto que sube y baja (show spanning-tree detail "
               "indica de dónde vino el último cambio) y activa PortFast o edge en los "
               "puertos de acceso." if warning else
               "Un cambio aislado es normal al conectar un equipo; si los puertos de "
               "acceso no tienen PortFast o edge, cada equipo que arranca provoca uno.")
        ),
        title_en=("Repeated Spanning Tree topology changes (%d)" if warning
                  else "Spanning Tree topology change (%d)") % episodes,
        detail_en=(
            "%d STP topology change(s) seen over %.0f s (%d notification BPDUs and %d with "
            "the Topology Change flag), announced by: %s. On every change the switches "
            "age out their MAC tables within seconds, flood traffic and short outages "
            "can follow. %s"
            % (episodes, span, stp.tcn, stp.tc_flags, senders,
               "If it keeps happening, find the port going up and down (show "
               "spanning-tree detail tells where the last change came from) and enable "
               "PortFast or edge on access ports." if warning else
               "A single change is normal when a device is plugged in; without PortFast "
               "or edge on access ports, every device that boots causes one.")
        ),
        evidence={
            "episodes": episodes, "tcn_bpdus": stp.tcn, "tc_flag_bpdus": stp.tc_flags,
            "senders": sorted(stp.senders)[:10], "span_s": round(span, 1),
        },
    )]
