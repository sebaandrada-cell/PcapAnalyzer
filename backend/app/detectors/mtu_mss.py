"""MTU/MSS problems: low negotiated MSS, ICMP Fragmentation Needed and
suspected PMTUD black holes."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue
from ._util import conv_label


def _detect_mss_low(state, issues: List[Issue]) -> None:
    for conv in state.tcp_convs.values():
        negotiated = [m for m in (conv.mss_client, conv.mss_server) if m]
        if not negotiated:
            continue
        effective = min(negotiated)
        if effective >= config.MSS_LOW_THRESHOLD:
            continue
        issues.append(
            Issue(
                id="mss-low-%d" % conv.stream_id,
                type="mss_low",
                severity="info",
                title="MSS negociado bajo (%d bytes)" % effective,
                detail=(
                    "La conversación %s negoció un MSS efectivo de %d bytes "
                    "(umbral: %d). Suele indicar un túnel/VPN u overhead de "
                    "encapsulado en el camino." % (conv_label(conv), effective,
                                                   config.MSS_LOW_THRESHOLD)
                ),
                title_en="Low negotiated MSS (%d bytes)" % effective,
                detail_en=(
                    "Conversation %s negotiated an effective MSS of %d bytes "
                    "(threshold: %d). Usually indicates a tunnel/VPN or "
                    "encapsulation overhead on the path."
                    % (conv_label(conv), effective, config.MSS_LOW_THRESHOLD)
                ),
                conversation=conv_label(conv),
                evidence={
                    "stream_id": conv.stream_id,
                    "mss_client": conv.mss_client,
                    "mss_server": conv.mss_server,
                },
            )
        )


_IPSEC_UDP_PORTS = {500, 4500}


def _quotes_tunnel(event) -> bool:
    """The ICMP is about an encrypted IPsec packet (ESP, or NAT-T / IKE in UDP)."""
    if event.quoted_proto == 50:
        return True
    return event.quoted_proto in (17, None) and bool(set(event.quoted_ports) & _IPSEC_UDP_PORTS)


def _detect_icmp_frag_needed(state, issues: List[Issue]) -> None:
    grouped = {}
    for event in state.icmp_frag_events:
        key = (event.src, event.dst, event.mtu, _quotes_tunnel(event))
        grouped.setdefault(key, []).append(event)
    for idx, ((router, host, mtu, tunnel), events) in enumerate(grouped.items()):
        quoted = next((e for e in events if e.quoted_dst), None)
        evidence = {"router": router, "affected_host": host,
                    "path_mtu": mtu, "events": len(events), "tunnel_outer": tunnel}
        if quoted is not None:
            evidence.update(quoted_src=quoted.quoted_src, quoted_dst=quoted.quoted_dst,
                            quoted_proto=quoted.quoted_proto)
        if tunnel:
            peer = quoted.quoted_dst if quoted is not None else "?"
            title = "El túnel IPsec no cabe en el camino (MTU %d)" % mtu
            detail = (
                "El router %s avisó %d vez/veces al gateway %s de que sus paquetes "
                "cifrados del túnel IPsec hacia %s no caben en el camino (MTU %d). "
                "El paquete ya va cifrado: lo que no cabe es el tráfico interior más "
                "el overhead del túnel. Baja el MTU de la interfaz del túnel o ajusta "
                "el MSS de TCP en el gateway (MSS clamping); si no, los paquetes "
                "grandes se fragmentarán o se perderán." % (router, len(events), host,
                                                          peer, mtu))
            title_en = "IPsec tunnel does not fit the path (MTU %d)" % mtu
            detail_en = (
                "Router %s told gateway %s (%d notice(s)) that its encrypted IPsec "
                "packets towards %s do not fit the path (MTU %d). The packet is "
                "already encrypted: what does not fit is the inner traffic plus the "
                "tunnel overhead. Lower the MTU of the tunnel interface or clamp the "
                "TCP MSS on the gateway; otherwise large packets will be fragmented "
                "or lost." % (router, host, len(events), peer, mtu))
        else:
            title = "ICMP Fragmentation Needed (MTU %d en el camino)" % mtu
            detail = (
                "El router %s notificó a %s que sus paquetes exceden el MTU "
                "del camino (%d bytes, %d aviso(s)). Si el emisor no reduce "
                "el tamaño, ese tráfico se perderá." % (router, host, mtu,
                                                        len(events)))
            title_en = "ICMP Fragmentation Needed (path MTU %d)" % mtu
            detail_en = (
                "Router %s told %s that its packets exceed the path MTU "
                "(%d bytes, %d notice(s)). If the sender does not reduce the "
                "size, that traffic will be lost." % (router, host, mtu, len(events)))
        issues.append(
            Issue(
                id="icmp-frag-needed-%d" % idx,
                type="icmp_frag_needed",
                severity="warning",
                title=title,
                detail=detail,
                title_en=title_en,
                detail_en=detail_en,
                conversation="%s <-> %s" % (router, host),
                evidence=evidence,
            )
        )


def _icmp_explains(conv, event) -> bool:
    """An ICMP about this flow means PMTUD works for it (no black hole). Without
    the quoted packet, fall back to "the ICMP reached one of the endpoints"."""
    if event.quoted_src and event.quoted_dst:
        quoted = {event.quoted_src, event.quoted_dst}
        # TCP inside a visible tunnel: an ICMP about the tunnel packets is
        # about this flow too.
        if conv.tunnel is not None and quoted == set(conv.tunnel[1]):
            return True
        return quoted == {conv.src, conv.dst}
    return event.dst in (conv.src, conv.dst)


def _detect_pmtud_blackhole(state, issues: List[Issue]) -> None:
    for conv in state.tcp_convs.values():
        if conv.full_size_retrans < config.PMTUD_MIN_FULLSIZE_RETRANS:
            continue
        # An ICMP frag-needed about this flow means it is not a black hole;
        # the icmp_frag_needed issue already covers it.
        if any(_icmp_explains(conv, e) for e in state.icmp_frag_events):
            continue
        issues.append(
            Issue(
                id="pmtud-blackhole-%d" % conv.stream_id,
                type="pmtud_blackhole",
                severity="warning",
                title="Posible agujero negro PMTUD",
                detail=(
                    "La conversación %s retransmitió %d veces segmentos de tamaño "
                    "máximo (MSS) sin que se observara ningún ICMP Fragmentation "
                    "Needed hacia sus extremos. Patrón típico de PMTUD roto: los "
                    "paquetes grandes se descartan silenciosamente en el camino."
                    % (conv_label(conv), conv.full_size_retrans)
                ),
                title_en="Possible PMTUD black hole",
                detail_en=(
                    "Conversation %s retransmitted maximum-size segments (MSS) "
                    "%d times with no ICMP Fragmentation Needed seen towards its "
                    "endpoints. Typical of broken PMTUD: large packets are "
                    "silently dropped on the path."
                    % (conv_label(conv), conv.full_size_retrans)
                ),
                conversation=conv_label(conv),
                evidence={
                    "stream_id": conv.stream_id,
                    "full_size_retransmissions": conv.full_size_retrans,
                    "mss_client": conv.mss_client,
                    "mss_server": conv.mss_server,
                },
            )
        )


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    _detect_mss_low(state, issues)
    _detect_icmp_frag_needed(state, issues)
    _detect_pmtud_blackhole(state, issues)
    return issues
