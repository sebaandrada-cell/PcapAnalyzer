"""Connections that die while idle: a firewall, NAT or balancer forgot the session."""
from __future__ import annotations

from typing import Dict, List, Tuple

from ..analysis.pauses import idle_cut, longest_survived
from ..models import Issue
from ._util import conv_label

_MAX_STREAMS = 10


def duration(seconds: float, lang: str = "es") -> str:
    if seconds < 120:
        return "%.0f s" % seconds
    if seconds < 7200:
        return "%.0f min" % (seconds / 60)
    return ("%.1f h" % (seconds / 3600)).replace(".", "." if lang == "en" else ",")


def detect(state) -> List[Issue]:
    cut: Dict[Tuple[str, int], list] = {}
    survived: Dict[Tuple[str, int], float] = {}
    for conv in state.tcp_convs.values():
        key = (conv.dst, conv.dst_port)
        found = idle_cut(conv.pause)
        # Both directions must be in the capture: a one-way capture never sees the answer.
        if found is not None and conv.bytes_fwd and conv.bytes_rev:
            cut.setdefault(key, []).append((conv, found))
        survived[key] = max(survived.get(key, 0.0), longest_survived(conv.pause))

    issues: List[Issue] = []
    for key, found in sorted(cut.items()):
        server, port = key
        shortest = min(item.idle_s for _, item in found)
        longest = max(item.idle_s for _, item in found)
        resets = sum(1 for _, item in found if item.how == "reset")
        silent = len(found) - resets
        ok = survived[key] if survived[key] < shortest else 0.0
        how_es = " y ".join(filter(None, [
            "%d recibió un RST" % resets if resets else "",
            "%d no recibió ninguna respuesta" % silent if silent else ""]))
        how_en = " and ".join(filter(None, [
            "%d got a RST" % resets if resets else "",
            "%d got no answer at all" % silent if silent else ""]))
        range_es = duration(shortest) if longest < shortest * 1.05 else "entre %s y %s" % (
            duration(shortest), duration(longest))
        range_en = duration(shortest, "en") if longest < shortest * 1.05 else "between %s and %s" % (
            duration(shortest, "en"), duration(longest, "en"))
        issues.append(Issue(
            id="tcp-idle-cut-%d" % len(issues),
            type="tcp_idle_cut",
            severity="warning",
            title="Conexiones con %s:%d cortadas tras un rato sin tráfico" % (server, port),
            detail=(
                "%d conversación(es) con %s:%d murieron al volver a usarse después de estar en "
                "silencio (%s): %s. Es lo que ocurre cuando un firewall, un NAT o un balanceador "
                "borra la sesión por inactividad mientras los dos extremos la creen abierta.%s"
                % (len(found), server, port, range_es, how_es,
                   " Tras %s de silencio otra conexión sí respondió, así que el límite está "
                   "entre esos dos valores." % duration(ok) if ok else "")),
            title_en="Connections to %s:%d cut after being idle" % (server, port),
            detail_en=(
                "%d conversation(s) with %s:%d were dead when used again after a silence "
                "(%s): %s. That is what happens when a firewall, NAT or load balancer drops the "
                "session for inactivity while both ends believe it is open.%s"
                % (len(found), server, port, range_en, how_en,
                   " After %s of silence another connection did answer, so the limit lies "
                   "between those two values." % duration(ok, "en") if ok else "")),
            conversation=conv_label(found[0][0]),
            evidence={
                "server": server, "port": port, "conversations": len(found),
                "shortest_idle_s": round(shortest, 1), "longest_idle_s": round(longest, 1),
                "survived_idle_s": round(ok, 1) or None, "resets": resets, "unanswered": silent,
                "stream_ids": [conv.stream_id for conv, _ in found[:_MAX_STREAMS]],
            },
        ))
    return issues
