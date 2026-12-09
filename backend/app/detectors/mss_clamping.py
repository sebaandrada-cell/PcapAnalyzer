"""TCP inside a tunnel with an MSS that does not fit the tunnel MTU.

Only for TCP the capture sees inside the tunnel (GRE, decrypted ESP): the SYN
shows the MSS after any clamping on the way. If MSS + 40 exceeds the tunnel
MTU, full-size segments will not fit once encapsulated: they get fragmented
or, with DF set, dropped. Warning when the path MTU comes from the capture
(ICMP or fragments) or full-size segments were retransmitted; info when it is
assumed to be the usual Ethernet MTU."""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue
from . import _tunnel_mtu as tm
from ._util import conv_label

_MAX_EXAMPLES = 5
TCP_IPV4_HEADERS = 40


def detect(state) -> List[Issue]:
    by_tunnel: Dict[tm.TunnelKey, list] = {}
    for conv in state.tcp_convs.values():
        if conv.tunnel is not None:
            by_tunnel.setdefault(conv.tunnel, []).append(conv)
    if not by_tunnel:
        return []
    infos = tm.infer(state)
    issues: List[Issue] = []
    for key in sorted(by_tunnel):
        info = infos.get(key)
        if info is None or info.overhead is None:
            continue
        assumed = info.path_mtu is None
        if assumed:
            # A path that already carried bigger outer packets is not 1500.
            info.path_mtu = max(config.TUNNEL_PATH_MTU_DEFAULT, info.tunnel.max_outer_len)
        limit = info.tunnel_mtu - TCP_IPV4_HEADERS
        offending = []
        for conv in sorted(by_tunnel[key], key=lambda c: c.stream_id):
            negotiated = [m for m in (conv.mss_client, conv.mss_server) if m]
            if negotiated and min(negotiated) > limit:
                offending.append((conv, min(negotiated)))
        if not offending:
            continue
        retransmitted = any(conv.full_size_retrans for conv, _ in offending)
        severity = "info" if assumed and not retransmitted else "warning"
        largest = max(mss for _, mss in offending)
        a, b = info.pair
        examples = [conv_label(conv) for conv, _ in offending[:_MAX_EXAMPLES]]
        evidence = tm.tunnel_evidence(info)
        if assumed:
            evidence["path_mtu_source"] = "assumed"
        evidence.update(
            tunnel_mtu=info.tunnel_mtu, recommended_mss=limit, max_mss=largest,
            conversations=len(offending), examples=examples,
            stream_ids=[conv.stream_id for conv, _ in offending[:_MAX_EXAMPLES]],
            full_size_retransmissions=sum(conv.full_size_retrans for conv, _ in offending),
        )
        source_es = tm.source_text(info) if not assumed else (
            "el MTU Ethernet habitual de %d (no hay ICMP ni fragmentos que lo confirmen)"
            % info.path_mtu)
        source_en = tm.source_text(info, "en") if not assumed else (
            "the usual Ethernet MTU of %d (no ICMP or fragments confirm it)" % info.path_mtu)
        retrans_es = (" Ya hay retransmisiones de segmentos de tamaño máximo: es lo que "
                      "pasa cuando no caben." if retransmitted else "")
        retrans_en = (" Maximum-size segments are already being retransmitted, which is "
                      "what happens when they do not fit." if retransmitted else "")
        issues.append(Issue(
            id="mss-not-clamped-%d" % len(issues),
            type="mss_not_clamped",
            severity=severity,
            title="MSS sin ajustar dentro del túnel %s (%d > %d)"
                  % (tm.tunnel_label(info), largest, limit),
            detail=(
                "%d conversación(es) TCP dentro del túnel entre %s y %s negociaron un "
                "MSS de hasta %d bytes, pero al túnel solo le caben segmentos de %d "
                "(MTU del túnel %d: camino de %d según %s, menos el encapsulado, de %s). "
                "Los segmentos grandes se fragmentarán al encapsularse o, con DF, se "
                "perderán.%s Activa el MSS clamping en el gateway a %d o menos. "
                "Ejemplos: %s."
                % (len(offending), a, b, largest, limit, info.tunnel_mtu, info.path_mtu,
                   source_es, tm.overhead_text(info), retrans_es, limit,
                   ", ".join(examples))),
            title_en="MSS not clamped inside the %s tunnel (%d > %d)"
                     % (tm.tunnel_label(info, "en"), largest, limit),
            detail_en=(
                "%d TCP conversation(s) inside the tunnel between %s and %s negotiated "
                "an MSS of up to %d bytes, but the tunnel only fits %d-byte segments "
                "(tunnel MTU %d: a %d-byte path according to %s, minus the "
                "encapsulation, %s). Large segments will be fragmented once encapsulated "
                "or, with DF set, dropped.%s Enable MSS clamping on the gateway at %d "
                "or less. Examples: %s."
                % (len(offending), a, b, largest, limit, info.tunnel_mtu, info.path_mtu,
                   source_en, tm.overhead_text(info, "en"), retrans_en, limit,
                   ", ".join(examples))),
            conversation="%s <-> %s" % (a, b),
            evidence=evidence,
        ))
    return issues
