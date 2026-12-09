"""OSPF adjacencies forming and topology updates during the capture.

Database Description packets only flow while two routers (re)build an
adjacency, so seeing them means a neighbour came up or was reset; seeing that
several times for the same router is a flapping adjacency (MTU mismatch, a
link with errors, timers). Link State Updates carry topology changes and
periodic refreshes, so they only count in numbers."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    routers = state.stability.ospf
    rows = [
        (rid, r) for rid, r in routers.items()
        if r.dbd_episodes.count > 0 or r.lsu >= config.OSPF_LSU_MIN
    ]
    if not rows:
        return []
    rows.sort(key=lambda item: (-item[1].dbd_episodes.count, -item[1].lsu, item[0]))
    flapping = [rid for rid, r in rows if r.dbd_episodes.count >= config.OSPF_FLAP_MIN_ADJACENCIES]
    adjacencies = sum(r.dbd_episodes.count for _, r in rows)
    updates = sum(r.lsu for _, r in rows)
    listing = "; ".join(
        "%s (%d adyacencia(s), %d LS Update)" % (rid, r.dbd_episodes.count, r.lsu) for rid, r in rows[:5])
    listing_en = "; ".join(
        "%s (%d adjacency(ies), %d LS Update)" % (rid, r.dbd_episodes.count, r.lsu) for rid, r in rows[:5])
    if flapping:
        hint = ("La adyacencia de %s se forma más de una vez: suele ser un MTU distinto en "
                "los dos extremos (se queda en EXSTART), errores en el enlace o temporizadores "
                "hello/dead distintos." % ", ".join(flapping[:3]))
        hint_en = ("The adjacency of %s forms more than once: usually different MTUs on both "
                   "ends (stuck in EXSTART), link errors or mismatched hello/dead timers."
                   % ", ".join(flapping[:3]))
    elif adjacencies:
        hint = ("Una adyacencia que se forma durante la captura indica que un vecino arrancó "
                "o se reinició: compruébalo en el log del router.")
        hint_en = ("An adjacency forming during the capture means a neighbour started or was "
                   "reset: check the router log.")
    else:
        hint = ("Muchos LS Update en poco tiempo indican cambios de rutas; si coinciden con "
                "el problema, busca qué enlace cambió de estado.")
        hint_en = ("Many LS Updates in a short time mean routes are changing; if they match "
                   "the problem, look for the link that changed state.")
    return [Issue(
        id="ospf-changes",
        type="ospf_topology_change",
        severity="warning" if flapping else "info",
        title="Cambios en OSPF: %d adyacencia(s), %d LS Update" % (adjacencies, updates),
        detail="Routers OSPF: %s. %s" % (listing, hint),
        title_en="OSPF changes: %d adjacency(ies), %d LS Update" % (adjacencies, updates),
        detail_en="OSPF routers: %s. %s" % (listing_en, hint_en),
        evidence={
            "routers": [
                {"router": rid, "adjacencies": r.dbd_episodes.count, "dbd": r.dbd, "ls_updates": r.lsu}
                for rid, r in rows[:10]
            ],
            "flapping": flapping[:10],
        },
    )]
