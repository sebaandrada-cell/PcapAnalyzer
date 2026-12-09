"""Tunnel MTU inferred from the capture (info).

Reported only when the capture shows the path MTU between the tunnel peers
(ICMP Fragmentation Needed about the tunnel, or outer packets fragmented on
the way): the issue gives the MTU the tunnel interface should have and the
TCP MSS to clamp to."""
from __future__ import annotations

from typing import List

from ..models import Issue
from . import _tunnel_mtu as tm

_MAX_ISSUES = 10
TCP_IPV4_HEADERS = 40


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for info in tm.sorted_infos(tm.infer(state)):
        mtu = info.tunnel_mtu
        if mtu is None or mtu <= TCP_IPV4_HEADERS:
            continue
        mss = mtu - TCP_IPV4_HEADERS
        a, b = info.pair
        evidence = tm.tunnel_evidence(info)
        evidence.update(tunnel_mtu=mtu, recommended_mss=mss)
        issues.append(Issue(
            id="tunnel-mtu-inferred-%d" % len(issues),
            type="tunnel_mtu_inferred",
            severity="info",
            title="MTU del túnel %s inferido: %d bytes" % (tm.tunnel_label(info), mtu),
            detail=(
                "Entre %s y %s el camino admite paquetes de %d bytes, según %s. "
                "Restando el encapsulado del túnel (%s), al túnel le caben paquetes "
                "de hasta %d bytes. Configura el MTU de la interfaz del túnel en %d "
                "o menos y el MSS de TCP (MSS clamping) en %d o menos (%d con IPv6 "
                "dentro del túnel)."
                % (a, b, info.path_mtu, tm.source_text(info), tm.overhead_text(info),
                   mtu, mtu, mss, mss - 20)),
            title_en="%s tunnel MTU inferred: %d bytes" % (tm.tunnel_label(info, "en"), mtu),
            detail_en=(
                "Between %s and %s the path carries packets of %d bytes, according "
                "to %s. After the tunnel encapsulation (%s), the tunnel fits packets "
                "of up to %d bytes. Set the tunnel interface MTU to %d or less and "
                "clamp the TCP MSS to %d or less (%d with IPv6 inside the tunnel)."
                % (a, b, info.path_mtu, tm.source_text(info, "en"),
                   tm.overhead_text(info, "en"), mtu, mtu, mss, mss - 20)),
            conversation="%s <-> %s" % (a, b),
            evidence=evidence,
        ))
        if len(issues) >= _MAX_ISSUES:
            break
    return issues
