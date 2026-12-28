"""Pauses of ~200 ms: small writes waiting for a delayed ACK (Nagle's algorithm)."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue
from ._util import conv_label


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for conv in state.tcp_convs.values():
        pause = conv.pause
        if pause.stalls < config.DELACK_MIN_STALLS:
            continue
        typical = pause.waited_s / pause.stalls * 1000
        label = conv_label(conv)
        issues.append(Issue(
            id="tcp-delayed-ack-%d" % conv.stream_id,
            type="tcp_delayed_ack_stalls",
            severity="warning",
            title="Pausas repetidas esperando un ACK retardado",
            detail=(
                "En %s un extremo envió un trozo pequeño, esperó unos %.0f ms a que el otro lo "
                "confirmara y solo entonces mandó el siguiente. Pasó %d veces: al menos %.1f s "
                "perdidos sin que falte red ni servidor. Es el choque entre el algoritmo de Nagle (en "
                "quien envía) y el ACK retardado (en quien recibe), típico de aplicaciones que "
                "escriben cada petición en varios trozos."
                % (label, typical, pause.stalls, pause.stalled_s)),
            title_en="Repeated pauses waiting for a delayed ACK",
            detail_en=(
                "In %s one end sent a small piece, waited about %.0f ms for the other to "
                "acknowledge it and only then sent the next one. It happened %d times: at least %.1f s "
                "lost with nothing wrong in the network or the server. It is Nagle's algorithm "
                "(sender) meeting delayed ACKs (receiver), typical of applications that write "
                "each request in several pieces."
                % (label, typical, pause.stalls, pause.stalled_s)),
            conversation=label,
            evidence={"stream_id": conv.stream_id, "stalls": pause.stalls,
                      "typical_wait_ms": round(typical, 1), "lost_s": round(pause.stalled_s, 2)},
        ))
    return issues
