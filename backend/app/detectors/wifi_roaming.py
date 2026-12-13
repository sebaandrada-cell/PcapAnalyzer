"""Slow Wi-Fi roaming per client.

A roam is timed from the client's reassociation request to the new access
point (or from the 802.11r authentication right before it) until the client
can send data again: the end of the 4-way handshake, the reassociation
response with 802.11r, or the first data frame on an open network. Voice and
video need well under 150 ms; a roam that repeats the whole 802.1X login with
the RADIUS server usually takes several hundred. Thresholds WIFI_ROAM_* are
provisional.
"""
from __future__ import annotations

from statistics import median
from typing import List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for client, roams in sorted(state.wifi.roams.items()):
        slow = [r for r in roams if r.ms > config.WIFI_ROAM_SLOW_MS]
        if not slow:
            continue
        worst = max(r.ms for r in roams)
        typical = median(r.ms for r in roams)
        full_eap = sum(1 for r in slow if r.full_eap)
        fast = sum(1 for r in roams if r.fast)
        if full_eap:
            hint_es = (" En %d de los lentos el cliente repitió el inicio de sesión 802.1X completo "
                       "con el RADIUS: activa 802.11r (FT) u OKC/caché de PMK en el SSID." % full_eap)
            hint_en = (" In %d of the slow ones the client repeated the full 802.1X login with "
                       "RADIUS: enable 802.11r (FT) or OKC/PMK caching on the SSID." % full_eap)
        elif not fast:
            hint_es = (" Ninguno usó 802.11r (FT); si el SSID es de voz o vídeo, actívalo y revisa "
                       "que el cliente lo admita.")
            hint_en = (" None used 802.11r (FT); for a voice or video SSID, enable it and check the "
                       "client supports it.")
        else:
            hint_es = hint_en = ""
        aps = sorted({r.ap for r in slow})
        issues.append(Issue(
            id="wifi-roaming-%s" % client,
            type="wifi_slow_roaming",
            severity="critical" if worst > config.WIFI_ROAM_CRIT_MS else "warning",
            title="Roaming Wi-Fi lento de %s (hasta %.0f ms)" % (client, worst),
            detail=(
                "%s cambió de punto de acceso %d veces y %d tardaron más de %.0f ms en volver a "
                "mandar datos (mediana %.0f ms, peor %.0f ms). Durante ese hueco las llamadas se "
                "cortan y las sesiones pueden caer.%s"
                % (client, len(roams), len(slow), config.WIFI_ROAM_SLOW_MS, typical, worst, hint_es)
            ),
            title_en="Slow Wi-Fi roaming by %s (up to %.0f ms)" % (client, worst),
            detail_en=(
                "%s moved to another access point %d times and %d of them took more than %.0f ms to "
                "send data again (median %.0f ms, worst %.0f ms). During that gap calls drop out "
                "and sessions may break.%s"
                % (client, len(roams), len(slow), config.WIFI_ROAM_SLOW_MS, typical, worst, hint_en)
            ),
            evidence={"client": client, "roams": len(roams), "slow_roams": len(slow),
                      "median_ms": round(typical, 1), "max_ms": worst,
                      "full_8021x_roams": full_eap, "fast_transition_roams": fast,
                      "to_access_points": aps[:20],
                      "unfinished_roams": state.wifi.unfinished_roams.get(client, 0)},
        ))
    return issues
