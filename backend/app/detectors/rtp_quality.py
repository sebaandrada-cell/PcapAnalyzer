"""Choppy audio: RTP streams with packet loss or jitter above what voice tolerates.

Loss and mean jitter come from Wireshark's RTP stream analysis
(analysis/voip.py), so they match its RTP Streams window. Common guidance for
voice is under 1 % loss and under 30 ms of jitter; the thresholds are in
config (RTP_*) and are provisional until checked against real PBX captures.
Loss measured here only covers what was lost before the capture point.
"""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for stream in state.rtp_streams:
        if stream.packets < config.RTP_MIN_PACKETS:
            continue
        lossy = stream.lost_pct >= config.RTP_LOSS_WARN_PCT
        jittery = stream.mean_jitter_ms >= config.RTP_JITTER_WARN_MS
        if not lossy and not jittery:
            continue
        critical = stream.lost_pct >= config.RTP_LOSS_CRIT_PCT
        what_es = " y ".join(x for x in (
            "%.1f %% de pérdida (%d paquetes)" % (stream.lost_pct, stream.lost) if lossy else "",
            "jitter medio de %.0f ms (máximo %.0f ms)" % (stream.mean_jitter_ms, stream.max_jitter_ms) if jittery else "",
        ) if x)
        what_en = " and ".join(x for x in (
            "%.1f%% loss (%d packets)" % (stream.lost_pct, stream.lost) if lossy else "",
            "%.0f ms mean jitter (%.0f ms max)" % (stream.mean_jitter_ms, stream.max_jitter_ms) if jittery else "",
        ) if x)
        flow = "%s:%d -> %s:%d" % (stream.src, stream.src_port, stream.dst, stream.dst_port)
        issues.append(Issue(
            id="rtp-quality-%s-%s" % (flow.replace(" ", ""), stream.ssrc),
            type="rtp_quality",
            severity="critical" if critical else "warning",
            title="Audio entrecortado de %s a %s" % (stream.src, stream.dst),
            detail=(
                "El flujo RTP %s (%s, %d paquetes) tiene %s. Por encima del 1 %% de pérdida o de "
                "30 ms de jitter la voz se corta o suena robótica. La pérdida medida es solo la del "
                "tramo entre el emisor y el punto de captura, así que el problema está en ese tramo. "
                "Con jitter alto "
                "sin pérdida, revisa la QoS (DSCP EF) y la saturación del enlace de subida."
                % (flow, stream.payload, stream.packets, what_es)
            ),
            title_en="Choppy audio from %s to %s" % (stream.src, stream.dst),
            detail_en=(
                "RTP stream %s (%s, %d packets) has %s. Above 1%% loss or 30 ms of jitter voice "
                "breaks up or sounds robotic. Loss only covers the stretch between the sender and the capture point, so the problem is there. "
                "With high jitter and no loss, check QoS (DSCP EF) and uplink saturation."
                % (flow, stream.payload, stream.packets, what_en)
            ),
            conversation=flow,
            evidence={
                "src": stream.src, "dst": stream.dst, "ssrc": stream.ssrc, "codec": stream.payload, "packets": stream.packets,
                "lost": stream.lost, "lost_pct": stream.lost_pct,
                "mean_jitter_ms": stream.mean_jitter_ms, "max_jitter_ms": stream.max_jitter_ms,
                "max_delta_ms": stream.max_delta_ms,
            },
        ))
    return issues
