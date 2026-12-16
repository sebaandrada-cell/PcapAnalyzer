"""IPv6 that does not work: a name resolves to an IPv6 address (AAAA), the
client tries it, gets nothing back and only then connects over IPv4.

Happy Eyeballs hides it in browsers after a few hundred milliseconds, but
other applications wait for the full TCP timeout (20 s or more) on every
connection. Typical causes: router advertisements on a network with no IPv6
route out, or a firewall without IPv6 rules."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue


def fallback_cases(state) -> List[Tuple[str, object, float]]:
    """(name, failed IPv6 conversation, seconds until the IPv4 attempt)."""
    v4_by_name: Dict[str, list] = {}
    for conv in state.tcp_convs.values():
        name = state.resolved.get(conv.dst)
        if name and ":" not in conv.dst and conv.synack_seen:
            v4_by_name.setdefault(name, []).append(conv)

    cases = []
    for conv in sorted(state.tcp_convs.values(), key=lambda c: c.stream_id):
        if ":" not in conv.dst or conv.syn_ts is None or conv.synack_seen or conv.bytes_rev:
            continue
        name = state.resolved.get(conv.dst)
        if not name:
            continue
        later = [c for c in v4_by_name.get(name, ())
                 if c.dst_port == conv.dst_port and c.first_ts >= conv.syn_ts]
        if later:
            first = min(later, key=lambda c: c.first_ts)
            cases.append((name, conv, first.first_ts - conv.syn_ts))
    return cases


def detect(state) -> List[Issue]:
    cases = fallback_cases(state)
    if not cases:
        return []

    names = sorted({name for name, _, _ in cases})
    worst = max(delay for _, _, delay in cases)
    severity = "warning" if worst >= config.IPV6_FALLBACK_WARN_S else "info"
    clients = sorted({conv.src for _, conv, _ in cases})
    return [Issue(
        id="ipv6-fallback",
        type="ipv6_fallback",
        severity=severity,
        title="IPv6 no funciona: %d conexión(es) caen a IPv4" % len(cases),
        detail=("%s resuelven a IPv6 y el equipo %s lo intenta primero, pero esos SYN no "
                "reciben respuesta y acaba conectando por IPv4 hasta %.1f s después. Los "
                "navegadores lo disimulan; otras aplicaciones esperan en cada conexión. "
                "O se da IPv6 sin salida (anuncios de router o DHCPv6 en una red sin ruta "
                "IPv6) o falta la regla IPv6 en el firewall. Arregla la salida IPv6 o deja "
                "de anunciarla en esa red."
                % (", ".join(names[:4]), ", ".join(clients[:3]), worst)),
        title_en="IPv6 does not work: %d connection(s) fall back to IPv4" % len(cases),
        detail_en=("%s resolve to IPv6 and %s tries it first, but those SYNs get no answer "
                   "and it ends up connecting over IPv4 up to %.1f s later. Browsers hide "
                   "it; other applications wait on every connection. Either IPv6 is handed "
                   "out with no way out (router advertisements or DHCPv6 on a network with "
                   "no IPv6 route) or the firewall lacks the IPv6 rule. Fix the IPv6 exit "
                   "or stop announcing it on that network."
                   % (", ".join(names[:4]), ", ".join(clients[:3]), worst)),
        conversation=cases[0][1].dst,
        evidence={
            "names": names[:10],
            "attempts": len(cases),
            "max_delay_s": round(worst, 3),
            "clients": clients[:10],
            "stream_ids": [conv.stream_id for _, conv, _ in cases][:10],
        },
    )]
