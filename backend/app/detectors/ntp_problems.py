"""NTP problems: servers that do not answer, servers that refuse (Kiss-o'-Death
or "not synchronised"), and clocks far from the server's.

A wrong clock breaks Kerberos (5 minutes of tolerance), TLS certificate
checks, VPN certificates and log correlation. The offset uses the capture's
own timestamps as the client receive time, so it is only right when the
capture was taken on the client (or next to it)."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def _seconds(value: float) -> str:
    value = abs(value)
    if value >= 3600:
        return "%.1f h" % (value / 3600)
    if value >= 60:
        return "%.1f min" % (value / 60)
    return "%.2f s" % value


def _segundos(value: float) -> str:
    return _seconds(value).replace(".", ",")


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    end = state.last_ts or 0.0
    for (client, server), pair in sorted(state.services.ntp.items()):
        label = "%s → %s" % (client, server)
        if pair.replies == 0 and pair.requests >= config.NTP_MIN_UNANSWERED \
                and end - pair.first_ts >= 1.0:
            issues.append(Issue(
                id="ntp-unanswered-%d" % len(issues),
                type="ntp_unanswered",
                severity="warning",
                title="El servidor NTP %s no responde" % server,
                detail=("%s envió %d consultas NTP (UDP 123) sin respuesta. El reloj del "
                        "equipo deriva y, pasados unos minutos, falla Kerberos y algunas "
                        "validaciones de certificados. Revisa que el firewall permita UDP "
                        "123 hacia ese servidor y que el servidor esté vivo."
                        % (client, pair.requests)),
                title_en="NTP server %s does not answer" % server,
                detail_en=("%s sent %d NTP queries (UDP 123) with no answer. The clock "
                           "drifts and, after a few minutes, Kerberos and some certificate "
                           "checks fail. Check that the firewall allows UDP 123 to that "
                           "server and that the server is alive." % (client, pair.requests)),
                conversation=label,
                evidence={"client": client, "server": server, "requests": pair.requests},
            ))
            continue
        if pair.kiss or pair.stratum_16:
            reason = pair.kiss or "stratum 16"
            issues.append(Issue(
                id="ntp-refused-%d" % len(issues),
                type="ntp_refused",
                severity="warning",
                title="El servidor NTP %s no da la hora (%s)" % (server, reason),
                detail=("%s responde a %s sin una hora válida: %s. DENY o RSTR significan "
                        "que no le deja consultar (restricción de acceso), RATE que consulta "
                        "demasiado a menudo y «stratum 16» que el propio servidor no está "
                        "sincronizado." % (server, client, reason)),
                title_en="NTP server %s gives no time (%s)" % (server, reason),
                detail_en=("%s answers %s without a valid time: %s. DENY or RSTR mean it is "
                           "not allowed to ask (access restriction), RATE that it asks too "
                           "often and \"stratum 16\" that the server itself is not "
                           "synchronised." % (server, client, reason)),
                conversation=label,
                evidence={"client": client, "server": server, "kiss_code": pair.kiss,
                          "unsynchronised_replies": pair.stratum_16},
            ))
        if pair.offsets:
            offset = max(pair.offsets, key=abs)
            if abs(offset) < config.NTP_OFFSET_WARN_S:
                continue
            critical = abs(offset) >= config.NTP_OFFSET_CRIT_S
            ahead_es = "adelantado" if offset < 0 else "atrasado"
            ahead_en = "ahead" if offset < 0 else "behind"
            issues.append(Issue(
                id="ntp-offset-%d" % len(issues),
                type="ntp_clock_offset",
                severity="critical" if critical else "warning",
                title="Reloj desfasado %s respecto a %s" % (_segundos(offset), server),
                detail=("Según las respuestas NTP, el reloj de %s va %s %s respecto a %s. "
                        "%s El cálculo usa la hora de la captura: solo vale si se capturó en "
                        "ese equipo."
                        % (client, ahead_es, _segundos(offset), server,
                           "Con más de 5 minutos Kerberos rechaza los inicios de sesión "
                           "(KRB_AP_ERR_SKEW) y los certificados pueden darse por no "
                           "válidos." if critical else
                           "Todavía no rompe Kerberos, pero complica cruzar logs y puede ir "
                           "a más si el equipo no se corrige.")),
                title_en="Clock off by %s from %s" % (_seconds(offset), server),
                detail_en=("According to the NTP replies, the clock of %s is %s %s compared "
                           "with %s. %s The calculation uses the capture time: it is only "
                           "right if the capture was taken on that machine."
                           % (client, _seconds(offset), ahead_en, server,
                              "Beyond 5 minutes Kerberos rejects logons (KRB_AP_ERR_SKEW) "
                              "and certificates may be seen as not valid." if critical else
                              "It does not break Kerberos yet, but it makes logs harder to "
                              "line up and may grow if the machine does not correct it.")),
                conversation=label,
                evidence={"client": client, "server": server,
                          "offset_s": round(offset, 3), "replies": pair.replies},
            ))
    return issues
