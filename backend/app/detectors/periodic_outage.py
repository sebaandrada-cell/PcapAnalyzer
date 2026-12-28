"""All the traffic stops at regular intervals: something on the path cuts out."""
from __future__ import annotations

from typing import List

from ..analysis.pauses import periodic_outage
from ..models import Issue

_MAX_TIMES = 10


def detect(state) -> List[Issue]:
    if state.first_ts is None or state.last_ts is None:
        return []
    spans = [(c.first_ts, c.last_ts) for convs in (state.tcp_convs, state.udp_convs)
             for c in convs.values()]
    found = periodic_outage(state.silence, state.buckets, spans, state.first_ts, state.last_ts)
    if found is None:
        return []
    count = len(found.outages)
    return [Issue(
        id="periodic-outage",
        type="periodic_outage",
        severity="warning",
        title="Todo el tráfico se para cada %.0f s" % found.period_s,
        detail=(
            "La captura se queda en silencio %d veces, unos %.1f s cada vez y a intervalos "
            "regulares de %.0f s. Le pasa a la vez a todas las conversaciones (%d seguían "
            "abiertas antes y después), así que no es un servidor ni una aplicación: algo del "
            "camino, o el propio punto de captura, se detiene. Un ritmo tan fijo apunta a un "
            "temporizador: un puerto que se reinicia, un cambio de canal o de punto de acceso "
            "Wi-Fi, un equipo en alta disponibilidad que conmuta."
            % (count, found.typical_s, found.period_s, found.conversations)),
        title_en="All traffic stops every %.0f s" % found.period_s,
        detail_en=(
            "The capture goes quiet %d times, about %.1f s each and at regular intervals of "
            "%.0f s. It hits every conversation at once (%d were open before and after), so it "
            "is not one server or application: something on the path, or the capture point "
            "itself, stops. Such a fixed rhythm points to a timer: a port that restarts, a Wi-Fi "
            "channel or access point change, a high-availability pair that fails over."
            % (count, found.typical_s, found.period_s, found.conversations)),
        conversation=None,
        evidence={
            "outages": count, "period_s": round(found.period_s, 1),
            "typical_duration_s": round(found.typical_s, 1), "conversations": found.conversations,
            "times_s": [round(start - state.first_ts, 1) for start, _ in found.outages[:_MAX_TIMES]],
        },
    )]
