"""Tunnel packets with DF set that do not fit the path MTU.

A packet with Don't Fragment cannot be split: past the hop with the smaller
MTU it is dropped and, if ICMP gets through, the sender is told to shrink.
If the gateway keeps sending them after that ICMP, it ignores PMTUD (or the
inner hosts do) and the traffic is lost. Needs the path MTU from the capture
(ICMP about the tunnel or outer fragments)."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue
from . import _tunnel_mtu as tm

_MAX_ISSUES = 10


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for info in tm.sorted_infos(tm.infer(state)):
        if info.path_mtu is None:
            continue
        too_big = {size: entry for size, entry in info.tunnel.df_sizes.items()
                   if size > info.path_mtu}
        if not too_big:
            continue
        packets = int(sum(entry[0] for entry in too_big.values()))
        largest = max(too_big)
        after_icmp = info.first_icmp_ts is not None and any(
            entry[2] > info.first_icmp_ts for entry in too_big.values())
        severity = "warning" if packets >= config.TUNNEL_DF_MIN or after_icmp else "info"
        a, b = info.pair
        after_es = (" Se siguieron enviando después del ICMP Fragmentation Needed: el "
                    "gateway o los equipos de dentro no hacen caso del aviso (PMTUD "
                    "roto) y ese tráfico se pierde." if after_icmp else "")
        after_en = (" They kept being sent after the ICMP Fragmentation Needed: the gateway "
                    "or the hosts behind it ignore the notice (broken PMTUD) and that "
                    "traffic is lost." if after_icmp else "")
        mtu = info.tunnel_mtu
        fix_es = (" Baja el MTU del túnel a %d o menos, o ajusta el MSS de TCP a %d."
                  % (mtu, mtu - 40)) if mtu and mtu > 40 else ""
        fix_en = (" Lower the tunnel MTU to %d or less, or clamp the TCP MSS to %d."
                  % (mtu, mtu - 40)) if mtu and mtu > 40 else ""
        evidence = tm.tunnel_evidence(info)
        evidence.update(packets=packets, largest_packet=largest, after_icmp=after_icmp,
                        tunnel_mtu=mtu)
        issues.append(Issue(
            id="df-exceeds-tunnel-mtu-%d" % len(issues),
            type="df_exceeds_tunnel_mtu",
            severity=severity,
            title="Paquetes del túnel con DF que no caben en el camino (%d)" % packets,
            detail=(
                "Entre %s y %s hubo %d paquete(s) del túnel %s de hasta %d bytes con "
                "el bit DF (no fragmentar), y el camino solo admite %d según %s. No "
                "se pueden fragmentar: el salto con el MTU menor los descarta.%s%s"
                % (a, b, packets, tm.tunnel_label(info), largest, info.path_mtu,
                   tm.source_text(info), after_es, fix_es)),
            title_en="Tunnel packets with DF that do not fit the path (%d)" % packets,
            detail_en=(
                "Between %s and %s there were %d %s tunnel packet(s) of up to %d bytes "
                "with the DF (don't fragment) bit, and the path only carries %d "
                "according to %s. They cannot be fragmented: the hop with the smaller "
                "MTU drops them.%s%s"
                % (a, b, packets, tm.tunnel_label(info, "en"), largest, info.path_mtu,
                   tm.source_text(info, "en"), after_en, fix_en)),
            conversation="%s <-> %s" % (a, b),
            evidence=evidence,
        ))
        if len(issues) >= _MAX_ISSUES:
            break
    return issues
