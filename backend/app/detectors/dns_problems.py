"""DNS queries that never got a response or were answered too slowly.

One finding per server: a DNS server that is down leaves thousands of queries
unanswered, and one warning for each buried everything else."""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue


def _by_server(items) -> Dict[str, list]:
    groups: Dict[str, list] = {}
    for item in items:
        groups.setdefault(item.server, []).append(item)
    return groups


def _group_facts(items: list) -> dict:
    """What the grouped findings share: names and clients, a few of each."""
    names = sorted({item.name for item in items if item.name})
    clients = sorted({item.client for item in items})
    return {"names": names, "clients": clients,
            "names_text": ", ".join(names[:3]) or "?", "clients_text": ", ".join(clients[:3])}


def _many_unanswered(idx: int, server: str, queries: list) -> Issue:
    facts = _group_facts(queries)
    count = len(queries)
    return Issue(
        id="dns-unanswered-%d" % idx,
        type="dns_unanswered",
        severity="warning",
        title="Consultas DNS sin respuesta de %s (%d)" % (server, count),
        detail=(
            "%d consultas DNS a %s se quedaron sin respuesta en esta captura (p. ej. %s; "
            "clientes: %s). Si no contesta a ninguna, el servidor está caído o un firewall "
            "corta el puerto 53; la respuesta también pudo quedar fuera del intervalo "
            "capturado o de la interfaz observada."
            % (count, server, facts["names_text"], facts["clients_text"])
        ),
        title_en="DNS queries with no response from %s (%d)" % (server, count),
        detail_en=(
            "%d DNS queries to %s got no response in this capture (e.g. %s; clients: %s). "
            "If it answers none, the server is down or a firewall blocks port 53; the "
            "response may also be outside the capture interval or observed interface."
            % (count, server, facts["names_text"], facts["clients_text"])
        ),
        conversation=server,
        evidence={
            "server": server,
            "count": count,
            "query_names": facts["names"][:10],
            "clients": facts["clients"][:10],
            "capture_boundary_possible": True,
        },
    )


def _many_slow(idx: int, server: str, exchanges: list) -> Issue:
    facts = _group_facts(exchanges)
    count = len(exchanges)
    slowest = max(e.latency_s for e in exchanges) * 1000
    average = sum(e.latency_s for e in exchanges) / count * 1000
    threshold = config.DNS_SLOW_THRESHOLD_S * 1000
    return Issue(
        id="dns-slow-%d" % idx,
        type="dns_slow",
        severity="warning",
        title="Respuestas DNS lentas de %s (%d, hasta %.0f ms)" % (server, count, slowest),
        detail=(
            "%s tardó más de %.0f ms en responder %d consultas DNS: %.0f ms de media y "
            "%.0f ms la peor (p. ej. %s; clientes: %s)."
            % (server, threshold, count, average, slowest, facts["names_text"], facts["clients_text"])
        ),
        title_en="Slow DNS responses from %s (%d, up to %.0f ms)" % (server, count, slowest),
        detail_en=(
            "%s took more than %.0f ms to answer %d DNS queries: %.0f ms on average and "
            "%.0f ms the worst (e.g. %s; clients: %s)."
            % (server, threshold, count, average, slowest, facts["names_text"], facts["clients_text"])
        ),
        conversation=server,
        evidence={
            "server": server,
            "count": count,
            "latency_ms": round(slowest, 1),
            "query_names": facts["names"][:10],
            "clients": facts["clients"][:10],
        },
    )


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    unanswered = _by_server(query for pending in state.dns_pending.values() for query in pending)
    for idx, (server, queries) in enumerate(unanswered.items()):
        if len(queries) > 1:
            issues.append(_many_unanswered(idx, server, queries))
            continue
        query = queries[0]
        issues.append(
            Issue(
                id="dns-unanswered-%d" % idx,
                type="dns_unanswered",
                severity="warning",
                title="Consulta DNS sin respuesta",
                detail=(
                    "No se observó respuesta en esta captura para la consulta DNS "
                    "de %s para '%s' al servidor %s. La respuesta pudo quedar fuera "
                    "del intervalo capturado o de la interfaz observada."
                    % (query.client, query.name, query.server)
                ),
                title_en="DNS query with no response",
                detail_en=(
                    "No response was observed in this capture for the DNS query "
                    "from %s for '%s' to server %s. The response may be outside "
                    "the capture interval or observed interface."
                    % (query.client, query.name, query.server)
                ),
                conversation="%s <-> %s" % (query.client, query.server),
                evidence={
                    "query_name": query.name,
                    "server": query.server,
                    "capture_boundary_possible": True,
                },
            )
        )
    slow = _by_server(e for e in state.dns_answered if e.latency_s > config.DNS_SLOW_THRESHOLD_S)
    for idx, (server, exchanges) in enumerate(slow.items()):
        if len(exchanges) > 1:
            issues.append(_many_slow(idx, server, exchanges))
            continue
        exchange = exchanges[0]
        issues.append(
            Issue(
                id="dns-slow-%d" % idx,
                type="dns_slow",
                severity="warning",
                title="Respuesta DNS lenta (%.0f ms)" % (exchange.latency_s * 1000),
                detail=(
                    "La consulta DNS para '%s' tardó %.0f ms en ser respondida por %s "
                    "(umbral: %.0f ms)."
                    % (
                        exchange.name,
                        exchange.latency_s * 1000,
                        exchange.server,
                        config.DNS_SLOW_THRESHOLD_S * 1000,
                    )
                ),
                title_en="Slow DNS response (%.0f ms)" % (exchange.latency_s * 1000),
                detail_en=(
                    "The DNS query for '%s' took %.0f ms to be answered by %s "
                    "(threshold: %.0f ms)."
                    % (
                        exchange.name,
                        exchange.latency_s * 1000,
                        exchange.server,
                        config.DNS_SLOW_THRESHOLD_S * 1000,
                    )
                ),
                conversation="%s <-> %s" % (exchange.client, exchange.server),
                evidence={
                    "query_name": exchange.name,
                    "latency_ms": round(exchange.latency_s * 1000, 1),
                    "server": exchange.server,
                },
            )
        )
    return issues
