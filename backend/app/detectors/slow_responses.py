"""Services that take long to answer, measured without decrypting them."""
from __future__ import annotations

from statistics import median
from typing import List

from .. import config
from ..models import Issue

_MAX_STREAMS = 10


def _seconds(value: float, lang: str = "es") -> str:
    text = "%.1f" % value
    return text if lang == "en" else text.replace(".", ",")


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for (server, port), service in sorted(state.turns.services.items()):
        if (server, port) in state.http_servers:  # the HTTP detector already times it
            continue
        rtts = state.service_rtts.get((server, port))
        rtt = median(rtts) if rtts else 0.0
        # A wait close to a long-poll period is a server with nothing to say, not a slow one.
        waits = [s for s in service.samples if s[1] < config.TURN_LONG_POLL_S]
        slow = [s for s in waits if s[1] - rtt >= config.TURN_SLOW_S]
        if len(slow) < config.TURN_MIN_SLOW or len(slow) < config.TURN_MIN_SLOW_SHARE * len(waits):
            continue
        typical, worst = median(s[1] for s in slow), max(s[1] for s in slow)
        streams = list(dict.fromkeys(s[2] for s in slow))
        issues.append(Issue(
            id="tcp-slow-response-%d" % len(issues),
            type="tcp_slow_response",
            severity="warning",
            title="%s:%d tarda en responder" % (server, port),
            detail=(
                "%d de %d respuestas de %s:%d tardaron %s s o más en empezar (lo típico, %s s; la "
                "peor, %s s). Cuenta desde el último byte de la petición hasta el primero de la "
                "respuesta, así que se mide sin descifrar nada. %s"
                % (len(slow), len(waits), server, port, _seconds(config.TURN_SLOW_S),
                   _seconds(typical), _seconds(worst),
                   "La ida y vuelta de la red son %d ms: la espera está en el servidor o en algo que "
                   "él consulta." % round(rtt * 1000) if rtts else
                   "La captura no incluye el inicio de estas conexiones, así que falta saber cuánto "
                   "pone la red.")),
            title_en="%s:%d is slow to answer" % (server, port),
            detail_en=(
                "%d of %d answers from %s:%d took %s s or more to start (typically %s s; the worst, "
                "%s s). It runs from the last byte of the request to the first byte of the answer, "
                "so nothing has to be decrypted. %s"
                % (len(slow), len(waits), server, port, _seconds(config.TURN_SLOW_S, "en"),
                   _seconds(typical, "en"), _seconds(worst, "en"),
                   "The network round trip is %d ms: the wait is in the server or in something it "
                   "depends on." % round(rtt * 1000) if rtts else
                   "The capture does not include the start of these connections, so the network's "
                   "share is unknown.")),
            evidence={
                "server": server, "port": port, "slow_responses": len(slow), "responses": len(waits),
                "typical_slow_ms": round(typical * 1000, 1), "worst_ms": round(worst * 1000, 1),
                "network_ms": round(rtt * 1000, 1) if rtts else None, "encrypted": service.tls,
                "stream_ids": streams[:_MAX_STREAMS],
            },
        ))
    return issues
