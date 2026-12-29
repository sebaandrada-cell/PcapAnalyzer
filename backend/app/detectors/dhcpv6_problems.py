"""DHCPv6 requests nobody answers.

Windows asks for DHCPv6 on networks that have no IPv6 at all, so a lonely
Solicit is only information. It is a fault when a router tells the hosts to use
DHCPv6 (flag M, or O for the options), when a server answers others, or when a
client that already had a lease cannot renew it.
"""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue

_WITH_LEASE = {"request", "renew", "rebind"}


def detect(state) -> List[Issue]:
    requests = state.requests
    routers = sorted(requests.ra_managed)
    broken, harmless = {}, {}
    for (client, _), txn in sorted(requests.dhcpv6.items()):
        if txn.answered or txn.attempts < config.DHCPV6_MIN_ATTEMPTS:
            continue
        expected = bool(
            requests.dhcpv6_servers or requests.ra_managed or txn.kinds & _WITH_LEASE
            or ("information" in txn.kinds and requests.ra_other))
        group = broken if expected else harmless
        group[client] = group.get(client, 0) + txn.attempts
    group = broken or harmless
    if not group:
        return []
    clients = list(group)
    attempts = sum(group.values())
    if broken:
        if requests.dhcpv6_servers:
            why_es = ("Hay un servidor DHCPv6 que contesta a otros (%s): mira si le quedan direcciones y "
                      "si estos equipos están en otra VLAN." % ", ".join(sorted(requests.dhcpv6_servers)[:3]))
            why_en = ("A DHCPv6 server does answer others (%s): check whether it has addresses left and "
                      "whether these hosts are on another VLAN."
                      % ", ".join(sorted(requests.dhcpv6_servers)[:3]))
        elif routers:
            why_es = ("El router %s anuncia que las direcciones se piden por DHCPv6 (opción M), pero "
                      "nadie las da: falta el servidor o el relay en esa VLAN." % routers[0])
            why_en = ("Router %s tells the hosts to get their address from DHCPv6 (flag M), but nobody "
                      "hands them out: the server or the relay is missing on that VLAN." % routers[0])
        else:
            why_es = ("Piden renovar o confirmar algo que ya les dio un servidor, así que ese servidor "
                      "existía y ha dejado de contestar.")
            why_en = ("They are renewing or confirming something a server already gave them, so that "
                      "server existed and has stopped answering.")
    else:
        why_es = ("Ningún router de la captura pide usar DHCPv6, así que seguramente es Windows "
                  "preguntando por costumbre en una red solo IPv4. No causa averías, pero cualquier "
                  "equipo de la VLAN podría contestar y hacerse pasar por servidor DNS: si no usas "
                  "IPv6, bloquea DHCPv6 y los anuncios de router en los puertos de usuario.")
        why_en = ("No router in the capture asks for DHCPv6, so it is most likely Windows asking out of "
                  "habit on an IPv4-only network. It breaks nothing, but any host on the VLAN could "
                  "answer and pose as the DNS server: if you do not use IPv6, block DHCPv6 and router "
                  "advertisements on user ports.")
    return [Issue(
        id="dhcpv6-no-response",
        type="dhcpv6_no_response",
        severity="warning" if broken else "info",
        title="DHCPv6 sin respuesta (%d %s)" % (len(clients), "equipo" if len(clients) == 1 else "equipos"),
        detail="%d peticiones DHCPv6 repetidas sin respuesta, de %s. %s" % (
            attempts, ", ".join(clients[:3]), why_es),
        title_en="Unanswered DHCPv6 (%d %s)" % (len(clients), "host" if len(clients) == 1 else "hosts"),
        detail_en="%d repeated DHCPv6 requests with no answer, from %s. %s" % (
            attempts, ", ".join(clients[:3]), why_en),
        evidence={"clients": clients[:10], "count": len(clients), "requests": attempts,
                  "servers": sorted(requests.dhcpv6_servers)[:5], "routers_managed": routers[:5]},
    )]
