"""More than one DHCP server handing out leases, or more than one source of
IPv6 Router Advertisements: often a home router plugged into the office LAN.

Split scopes, DHCP failover and redundant IPv6 routers are legitimate, so the
finding lists every server with its MAC (to find the switch port) and asks to
confirm they are all known."""
from __future__ import annotations

from typing import List

from ..models import Issue


def _dhcp_issue(state) -> List[Issue]:
    servers = state.dhcp_servers
    if len(servers) < 2:
        return []
    rows = sorted(servers.items(), key=lambda item: item[1].first_ts)
    listing = "; ".join(
        "%s (%s, %d oferta(s), %d cliente(s))"
        % (ip, ", ".join(sorted(s.macs)) or "MAC desconocida", s.offers, len(s.clients))
        for ip, s in rows[:5])
    listing_en = "; ".join(
        "%s (%s, %d offer(s), %d client(s))"
        % (ip, ", ".join(sorted(s.macs)) or "unknown MAC", s.offers, len(s.clients))
        for ip, s in rows[:5])
    return [Issue(
        id="dhcp-multiple-servers",
        type="dhcp_rogue_server",
        severity="warning",
        title="Varios servidores DHCP repartiendo direcciones (%d)" % len(servers),
        detail=(
            "Contestaron a peticiones DHCP: %s. Si uno no es tuyo, suele ser un router "
            "doméstico conectado a la red: los equipos que le hagan caso recibirán una "
            "IP, puerta de enlace o DNS equivocados. Busca su MAC en la tabla del switch "
            "para encontrar el puerto. Un ámbito dividido o la conmutación por error de "
            "DHCP también dan dos servidores." % listing
        ),
        title_en="Several DHCP servers handing out addresses (%d)" % len(servers),
        detail_en=(
            "These answered DHCP requests: %s. If one is not yours it is usually a home "
            "router plugged into the network: clients that listen to it get the wrong "
            "IP, gateway or DNS. Look its MAC up in the switch table to find the port. "
            "A split scope or DHCP failover also gives two servers." % listing_en
        ),
        evidence={
            "servers": [
                {"server": ip, "macs": sorted(s.macs), "offers": s.offers, "acks": s.acks,
                 "clients": len(s.clients)}
                for ip, s in rows[:10]
            ],
        },
    )]


def _ra_issue(state) -> List[Issue]:
    routers = state.ipv6_routers
    if len(routers) < 2:
        return []
    rows = sorted(routers.items(), key=lambda item: item[1].first_ts)
    defaults = sum(1 for _, r in rows if r.default_router)
    listing = "; ".join("%s (%s)" % (ip, ", ".join(sorted(r.macs)) or "?") for ip, r in rows[:5])
    return [Issue(
        id="ipv6-multiple-routers",
        type="ipv6_rogue_ra",
        severity="warning" if defaults >= 2 else "info",
        title="Varios routers IPv6 anunciándose (%d)" % len(routers),
        detail=(
            "Enviaron anuncios de router IPv6 (RA): %s; %d se ofrecen como puerta de "
            "enlace. Un anuncio que no es tuyo desvía el tráfico IPv6 de los equipos, a "
            "menudo sin que nadie lo note. Dos routers redundantes son normales; si no "
            "reconoces uno, busca su MAC en el switch y valora activar RA Guard."
            % (listing, defaults)
        ),
        title_en="Several IPv6 routers advertising (%d)" % len(routers),
        detail_en=(
            "These sent IPv6 router advertisements (RA): %s; %d offer themselves as the "
            "default gateway. An advert that is not yours diverts the hosts' IPv6 "
            "traffic, often unnoticed. Two redundant routers are normal; if you do not "
            "recognise one, look its MAC up on the switch and consider RA Guard."
            % (listing, defaults)
        ),
        evidence={
            "routers": [
                {"router": ip, "macs": sorted(r.macs), "adverts": r.count,
                 "default_router": r.default_router}
                for ip, r in rows[:10]
            ],
        },
    )]


def detect(state) -> List[Issue]:
    return _dhcp_issue(state) + _ra_issue(state)
