"""Pings: some lost on the way, or none answered.

Loss counted on pings is a hint, not proof: routers answer ICMP when they have
time, and many hosts drop it on purpose. So a target that never answers a ping
but sends other traffic is only reported as information.
"""
from __future__ import annotations

from statistics import median
from typing import Dict, List

from .. import config
from ..models import Issue


def _pct(value: float) -> str:
    return "%.1f" % value


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    end = state.last_ts or 0.0
    silent: Dict[tuple, dict] = {}
    for (client, target), pair in sorted(state.requests.pings.items()):
        if len(pair.ttls) >= 3 or client in state.requests.ping6_expired:
            continue  # a traceroute: most of its probes are meant to die on the way
        # The last ones may have been answered after the capture stopped.
        settled = [(ts, rtt) for ts, rtt in zip(pair.sent, pair.rtts)
                   if rtt is not None or end - ts >= config.PING_REPLY_WAIT_S]
        rtts = [rtt for _, rtt in settled if rtt is not None]
        sent, lost = len(settled), len(settled) - len(rtts)
        if not rtts:
            if sent >= config.PING_MIN_UNANSWERED:
                alive = state.talkers.get(target, {}).get("bytes_sent", 0) > 0
                group = silent.setdefault((client, alive), {"servers": [], "requests": 0})
                group["servers"].append(target)
                group["requests"] += sent
            continue
        pct = 100.0 * lost / sent
        if lost < config.PING_LOSS_MIN or pct < config.PING_LOSS_WARN_PCT:
            continue
        run = longest = 0
        for _, rtt in settled:
            run = run + 1 if rtt is None else 0
            longest = max(longest, run)
        rtt_ms = median(rtts) * 1000
        in_a_row = longest >= config.PING_LOSS_MIN
        issues.append(Issue(
            id="ping-loss-%d" % len(issues),
            type="ping_loss",
            severity="critical" if pct >= config.PING_LOSS_CRIT_PCT else "warning",
            title="Se pierde el %s %% de los pings a %s" % (_pct(pct).replace(".", ","), target),
            detail=("De %d pings de %s a %s, %d no tuvieron respuesta. %s Los que llegan tardan %s ms "
                    "(mediana). Algunos routers contestan a los pings solo cuando les sobra tiempo: "
                    "confírmalo mirando si el resto del tráfico con ese destino también pierde paquetes."
                    % (sent, client, target, lost,
                       "Hubo hasta %d seguidos sin respuesta, lo que parece un corte." % longest
                       if in_a_row else "Se pierden sueltos, como en un enlace saturado o con errores.",
                       _pct(rtt_ms).replace(".", ","))),
            title_en="%s%% of the pings to %s are lost" % (_pct(pct), target),
            detail_en=("Out of %d pings from %s to %s, %d got no answer. %s The ones that arrive take "
                       "%s ms (median). Some routers answer pings only when they have time to spare: "
                       "confirm it by checking whether the rest of the traffic with that target loses "
                       "packets too."
                       % (sent, client, target, lost,
                          "Up to %d in a row went unanswered, which looks like an outage." % longest
                          if in_a_row else "They are lost one by one, as on a congested or faulty link.",
                          _pct(rtt_ms))),
            conversation="%s <-> %s" % (client, target),
            evidence={"client": client, "server": target, "sent": sent, "lost": lost,
                      "loss_pct": round(pct, 1), "longest_run": longest,
                      "median_rtt_ms": round(rtt_ms, 1), "max_rtt_ms": round(max(rtts) * 1000, 1)},
        ))
    for (client, alive), group in sorted(silent.items()):
        servers = group["servers"]
        one = len(servers) == 1
        who_es = servers[0] if one else "%d destinos" % len(servers)
        who_en = servers[0] if one else "%d targets" % len(servers)
        issues.append(Issue(
            id="ping-unanswered-%d" % len(issues),
            type="ping_unanswered",
            severity="info" if alive else "warning",
            title="Sin respuesta a los pings: %s" % who_es,
            detail=("%s envió %d pings a %s y ninguno tuvo respuesta. %s"
                    % (client, group["requests"], ", ".join(servers[:5]),
                       "En la captura hay otro tráfico que sale de ahí, así que está encendido: lo "
                       "normal es que su firewall descarte el ping." if alive else
                       "Tampoco hay ningún otro paquete suyo en la captura: puede estar apagado, no "
                       "tener ruta de vuelta o quedarse detrás de un firewall que descarta sin avisar.")),
            title_en="Pings with no answer: %s" % who_en,
            detail_en=("%s sent %d pings to %s and none was answered. %s"
                       % (client, group["requests"], ", ".join(servers[:5]),
                          "The capture shows other traffic coming from there, so it is up: its firewall "
                          "most likely drops pings." if alive else
                          "There is no other packet from there in the capture either: it may be off, "
                          "have no route back or sit behind a firewall that drops silently.")),
            conversation="%s <-> %s" % (client, who_es) if one else None,
            evidence={"client": client, "servers": servers[:5], "targets": len(servers),
                      "requests": group["requests"], "seen_alive": alive},
        ))
    return issues
