"""RADIUS failures: rejected logins, servers that do not answer or answer late,
and CoA / Disconnect requests the NAS refused.

Evidence never names users: only how many distinct ones were affected (see
analysis/auth.py for how names are reduced to keyed hashes).
"""
from __future__ import annotations

from collections import Counter
from typing import Dict, List

from .. import config
from ..analysis.auth import (
    ACCESS_ACCEPT,
    ACCESS_REJECT,
    ACCESS_REQUEST,
    CODE_NAMES,
    COA_NAK,
    DISCONNECT_NAK,
    ERROR_CAUSES,
    method_name,
)
from ..models import Issue


def _group(txns, key) -> Dict[tuple, list]:
    groups: Dict[tuple, list] = {}
    for txn in txns:
        groups.setdefault(key(txn), []).append(txn)
    return groups


def _rejects(radius) -> List[Issue]:
    issues: List[Issue] = []
    final = [t for t in radius if t.code == ACCESS_REQUEST and t.response_code in (ACCESS_ACCEPT, ACCESS_REJECT)]
    for (server,), txns in sorted(_group(final, lambda t: (t.server,)).items()):
        rejected = [t for t in txns if t.response_code == ACCESS_REJECT]
        if not rejected:
            continue
        users = {t.user for t in rejected if t.user}
        pct = round(100.0 * len(rejected) / len(txns), 1)
        methods = Counter(method_name(t.eap_method) for t in rejected if t.eap_method)
        nas = sorted({t.client for t in rejected})
        critical = pct >= config.RADIUS_REJECT_CRIT_PCT and len(txns) >= config.RADIUS_REJECT_CRIT_MIN
        evidence = {
            "server": server,
            "nas": nas[:5],
            "count": len(rejected),
            "answers": len(txns),
            "reject_pct": pct,
            "users": len(users),
            "eap_methods": dict(sorted(methods.items())),
        }
        method_es = (" Método EAP: %s." % ", ".join(sorted(methods))) if methods else ""
        method_en = (" EAP method: %s." % ", ".join(sorted(methods))) if methods else ""
        if len(users) <= 1:
            cause_es = ("Un solo usuario rechazado: contraseña o certificado del cliente, cuenta "
                        "bloqueada o caducada, o fuera del grupo que exige la política.")
            cause_en = ("A single user was rejected: client password or certificate, locked or "
                        "expired account, or not in the group the policy requires.")
        else:
            cause_es = ("Varios usuarios rechazados: revisa la política del servidor (condiciones, "
                        "grupos), su conexión con el directorio (AD/LDAP) y el certificado del "
                        "servidor si el método es PEAP o EAP-TLS.")
            cause_en = ("Several users were rejected: check the server policy (conditions, groups), "
                        "its link to the directory (AD/LDAP) and the server certificate if the "
                        "method is PEAP or EAP-TLS.")
        issues.append(Issue(
            id="radius-access-reject-%s" % server,
            type="radius_access_reject",
            severity="critical" if critical else "warning",
            title="El servidor RADIUS %s rechazó accesos (Access-Reject: %d de %d)"
                  % (server, len(rejected), len(txns)),
            detail=(
                "%d de %d respuestas finales de %s fueron Access-Reject (%.1f %%), para %d "
                "usuario(s) distinto(s).%s %s El motivo exacto está en el log del servidor "
                "(NPS, ClearPass, FreeRADIUS, ISE), no en la captura."
                % (len(rejected), len(txns), server, pct, len(users), method_es, cause_es)
            ),
            title_en="RADIUS server %s rejected access (Access-Reject: %d of %d)"
                     % (server, len(rejected), len(txns)),
            detail_en=(
                "%d of %d final answers from %s were Access-Reject (%.1f%%), for %d distinct "
                "user(s).%s %s The exact reason is in the server log (NPS, ClearPass, "
                "FreeRADIUS, ISE), not in the capture."
                % (len(rejected), len(txns), server, pct, len(users), method_en, cause_en)
            ),
            conversation=None,
            evidence=evidence,
        ))
    return issues


def _no_response(radius) -> List[Issue]:
    issues: List[Issue] = []
    for (server, port), txns in sorted(_group(radius, lambda t: (t.server, t.server_port)).items()):
        unanswered = [t for t in txns if t.response_code is None]
        copies = sum(t.copies for t in unanswered)
        if not unanswered or copies < config.RADIUS_NO_RESPONSE_MIN:
            continue
        answered = len(txns) - len(unanswered)
        kinds = Counter(CODE_NAMES.get(t.code, str(t.code)) for t in unanswered)
        no_msg_auth = sum(1 for t in unanswered
                          if t.code == ACCESS_REQUEST and not t.eap and not t.message_authenticator)
        evidence = {
            "server": server,
            "server_port": port,
            "clients": sorted({t.client for t in unanswered})[:5],
            "count": len(unanswered),
            "copies": copies,
            "answered": answered,
            "requests": dict(sorted(kinds.items())),
            "without_message_authenticator": no_msg_auth,
        }
        if answered == 0:
            cause_es = ("El servidor no contestó a nada: caído, un firewall filtra UDP %d, el NAS "
                        "no está dado de alta como cliente RADIUS o el secreto compartido no "
                        "coincide (el servidor descarta en silencio)." % port)
            cause_en = ("The server answered nothing: it is down, a firewall drops UDP %d, the NAS "
                        "is not registered as a RADIUS client, or the shared secret does not "
                        "match (the server drops silently)." % port)
        else:
            cause_es = ("El servidor contestó %d petición(es) y dejó otras sin respuesta: "
                        "saturado, pérdida de paquetes en el camino o un backend (AD/LDAP) "
                        "que no responde a tiempo." % answered)
            cause_en = ("The server answered %d request(s) and left others unanswered: overloaded, "
                        "packet loss on the path, or a backend (AD/LDAP) that does not answer "
                        "in time." % answered)
        extra_es = extra_en = ""
        if no_msg_auth:
            extra_es = (" %d Access-Request sin Message-Authenticator: desde los parches de "
                        "Blast-RADIUS (CVE-2024-3596) muchos servidores los descartan." % no_msg_auth)
            extra_en = (" %d Access-Request without Message-Authenticator: since the Blast-RADIUS "
                        "fixes (CVE-2024-3596) many servers drop them." % no_msg_auth)
        issues.append(Issue(
            id="radius-no-response-%s-%d" % (server, port),
            type="radius_no_response",
            severity="warning",
            title="Peticiones RADIUS sin respuesta hacia %s:%d (%d)" % (server, port, len(unanswered)),
            detail="%d petición(es) RADIUS (%d envíos con reintentos) hacia %s:%d sin respuesta. %s%s"
                   % (len(unanswered), copies, server, port, cause_es, extra_es),
            title_en="RADIUS requests with no answer towards %s:%d (%d)" % (server, port, len(unanswered)),
            detail_en="%d RADIUS request(s) (%d sends with retries) towards %s:%d got no answer. %s%s"
                      % (len(unanswered), copies, server, port, cause_en, extra_en),
            conversation=None,
            evidence=evidence,
        ))
    return issues


def _slow(radius) -> List[Issue]:
    issues: List[Issue] = []
    threshold = config.RADIUS_SLOW_THRESHOLD_S
    answered = [t for t in radius if t.response_ts is not None]
    for (server,), txns in sorted(_group(answered, lambda t: (t.server,)).items()):
        slow = [t for t in txns if t.response_ts - t.first_ts > threshold or t.copies > 1]
        if not slow:
            continue
        max_ms = round(max(t.response_ts - t.first_ts for t in slow) * 1000, 1)
        retried = sum(1 for t in slow if t.copies > 1)
        issues.append(Issue(
            id="radius-slow-%s" % server,
            type="radius_slow",
            severity="warning",
            title="Respuestas RADIUS lentas de %s (%d, máx. %.0f ms)" % (server, len(slow), max_ms),
            detail=(
                "%d respuesta(s) de %s tardaron más de %.0f ms o llegaron tras un reintento del "
                "NAS (%d con reintento; máximo %.0f ms). Con el timeout típico del NAS (3-5 s) "
                "el cliente acaba fallando o el NAS salta al servidor de respaldo. Suele ser el "
                "backend del servidor (AD/LDAP, base de datos, proxy RADIUS) más que la red."
                % (len(slow), server, threshold * 1000, retried, max_ms)
            ),
            title_en="Slow RADIUS answers from %s (%d, max %.0f ms)" % (server, len(slow), max_ms),
            detail_en=(
                "%d answer(s) from %s took longer than %.0f ms or came after a NAS retry (%d "
                "retried; max %.0f ms). With the usual NAS timeout (3-5 s) the client ends up "
                "failing or the NAS fails over to the backup server. It is usually the server "
                "backend (AD/LDAP, database, RADIUS proxy) rather than the network."
                % (len(slow), server, threshold * 1000, retried, max_ms)
            ),
            conversation=None,
            evidence={"server": server, "count": len(slow), "retried": retried,
                      "max_ms": max_ms, "threshold_ms": threshold * 1000},
        ))
    return issues


def _coa_naks(radius) -> List[Issue]:
    issues: List[Issue] = []
    naks = [t for t in radius if t.response_code in (COA_NAK, DISCONNECT_NAK)]
    for (nas,), txns in sorted(_group(naks, lambda t: (t.server,)).items()):
        causes = Counter(ERROR_CAUSES.get(t.error_cause, str(t.error_cause))
                         for t in txns if t.error_cause is not None)
        cause_list = ", ".join("%s (%d)" % item for item in sorted(causes.items())) or "-"
        issues.append(Issue(
            id="radius-coa-nak-%s" % nas,
            type="radius_coa_nak",
            severity="warning",
            title="El NAS %s rechazó cambios de autorización (CoA/Disconnect-NAK: %d)" % (nas, len(txns)),
            detail=(
                "%s respondió NAK a %d CoA o Disconnect-Request de %s. Error-Cause: %s. "
                "Habitual: la sesión ya no existe en el NAS (503), falta el atributo que "
                "identifica la sesión (402) o el NAS no tiene habilitado CoA para ese servidor."
                % (nas, len(txns), ", ".join(sorted({t.client for t in txns})[:3]), cause_list)
            ),
            title_en="NAS %s refused authorization changes (CoA/Disconnect-NAK: %d)" % (nas, len(txns)),
            detail_en=(
                "%s answered NAK to %d CoA or Disconnect-Request from %s. Error-Cause: %s. "
                "Common: the session no longer exists on the NAS (503), the attribute that "
                "identifies the session is missing (402), or CoA is not enabled on the NAS "
                "for that server."
                % (nas, len(txns), ", ".join(sorted({t.client for t in txns})[:3]), cause_list)
            ),
            conversation=None,
            evidence={"nas": nas, "servers": sorted({t.client for t in txns})[:5],
                      "count": len(txns), "error_causes": dict(sorted(causes.items()))},
        ))
    return issues


def detect(state) -> List[Issue]:
    radius = state.auth.radius
    if not radius:
        return []
    return _rejects(radius) + _no_response(radius) + _slow(radius) + _coa_naks(radius)
