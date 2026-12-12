"""Wi-Fi clients thrown out or refused: deauthentication and disassociation
reasons, failed authentication/association answers, and deauth floods.

The reason and status codes say who decided and why (IEEE 802.11-2020,
tables 9-49 and 9-50). A client leaving on its own (reasons 3 and 8) is
normal and only counted. Thresholds (WIFI_*) are provisional.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue

NORMAL_REASONS = frozenset({3, 8})  # the station is leaving
KEY_REASONS = frozenset({14, 15, 16, 23})  # wrong key or failed 802.1X

REASONS: Dict[int, Tuple[str, str]] = {
    1: ("sin motivo concreto", "unspecified"),
    2: ("la autenticación previa ya no es válida", "previous authentication no longer valid"),
    4: ("inactividad", "inactivity"),
    5: ("el punto de acceso no admite más clientes", "the access point cannot handle more clients"),
    6: ("trama de un cliente no autenticado", "frame from an unauthenticated client"),
    7: ("trama de un cliente no asociado", "frame from an unassociated client"),
    9: ("el cliente no se había autenticado", "the client was not authenticated"),
    14: ("fallo de integridad (MIC): clave o cifrado que no coinciden", "MIC failure: mismatched key or cipher"),
    15: ("se agotó el tiempo del 4-way handshake: casi siempre contraseña WPA incorrecta",
         "4-way handshake timeout: almost always a wrong WPA passphrase"),
    16: ("se agotó el tiempo del intercambio de clave de grupo", "group key handshake timeout"),
    23: ("falló la autenticación 802.1X (RADIUS)", "802.1X (RADIUS) authentication failed"),
    34: ("demasiadas tramas sin ACK: el cliente está fuera de alcance", "too many unacknowledged frames: the client is out of range"),
}
STATUSES: Dict[int, Tuple[str, str]] = {
    1: ("fallo sin especificar", "unspecified failure"),
    12: ("rechazada por otro motivo", "refused for another reason"),
    13: ("algoritmo de autenticación no admitido", "authentication algorithm not supported"),
    15: ("falló el desafío de autenticación", "authentication challenge failed"),
    17: ("el punto de acceso está lleno", "the access point is full"),
    18: ("el cliente no admite las velocidades básicas", "the client does not support the basic rates"),
    37: ("petición rechazada", "request declined"),
    53: ("PMKID no válido", "invalid PMKID"),
}


def _reason(code: int) -> Tuple[str, str]:
    return REASONS.get(code, ("código %d" % code, "code %d" % code))


def _status(code: int) -> Tuple[str, str]:
    return STATUSES.get(code, ("código %d" % code, "code %d" % code))


def _disconnects(wifi, flooding) -> List[Issue]:
    by_sender: Dict[str, Dict[int, int]] = {}
    normal: Dict[str, int] = {}
    for (sender, _receiver, _kind, reason), count in wifi.disconnects.items():
        if sender in flooding:
            continue  # already reported as a flood
        if reason in NORMAL_REASONS:
            normal[sender] = normal.get(sender, 0) + count
            continue
        reasons = by_sender.setdefault(sender, {})
        reasons[reason] = reasons.get(reason, 0) + count
    issues: List[Issue] = []
    for sender, reasons in sorted(by_sender.items(), key=lambda item: -sum(item[1].values())):
        total = sum(reasons.values())
        keys = sorted(set(reasons) & KEY_REASONS)
        if total < config.WIFI_DISCONNECT_WARN and not keys:
            severity = "info"
        else:
            severity = "warning"
        ordered = sorted(reasons.items(), key=lambda item: -item[1])
        es = "; ".join("%d × %d (%s)" % (n, code, _reason(code)[0]) for code, n in ordered[:5])
        en = "; ".join("%d × %d (%s)" % (n, code, _reason(code)[1]) for code, n in ordered[:5])
        issues.append(Issue(
            id="wifi-disconnects-%s" % sender,
            type="wifi_disconnects",
            severity=severity,
            title="Desconexiones Wi-Fi enviadas por %s (%d)" % (sender, total),
            detail=(
                "%s envió %d desautenticaciones o desasociaciones con motivo: %s.%s"
                % (sender, total, es,
                   " Los motivos 14, 15, 16 o 23 apuntan a la clave o al 802.1X, no a la radio."
                   if keys else "")
            ),
            title_en="Wi-Fi disconnections sent by %s (%d)" % (sender, total),
            detail_en=(
                "%s sent %d deauthentications or disassociations with reason: %s.%s"
                % (sender, total, en,
                   " Reasons 14, 15, 16 or 23 point to the key or 802.1X, not the radio."
                   if keys else "")
            ),
            evidence={"sender": sender, "frames": total,
                      "by_reason": {str(code): n for code, n in ordered},
                      "client_leaving_frames": normal.get(sender, 0)},
        ))
    return issues


def _refusals(wifi) -> List[Issue]:
    by_responder: Dict[str, Dict[Tuple[str, int], int]] = {}
    clients: Dict[str, set] = {}
    for (responder, client, kind, status), count in wifi.refusals.items():
        table = by_responder.setdefault(responder, {})
        table[(kind, status)] = table.get((kind, status), 0) + count
        clients.setdefault(responder, set()).add(client)
    issues: List[Issue] = []
    for responder, table in sorted(by_responder.items()):
        total = sum(table.values())
        ordered = sorted(table.items(), key=lambda item: -item[1])
        es = "; ".join("%d × %s %d (%s)" % (n, kind, code, _status(code)[0]) for (kind, code), n in ordered[:5])
        en = "; ".join("%d × %s %d (%s)" % (n, kind, code, _status(code)[1]) for (kind, code), n in ordered[:5])
        who = sorted(clients[responder])
        issues.append(Issue(
            id="wifi-join-refused-%s" % responder,
            type="wifi_join_refused",
            severity="warning",
            title="%s rechaza la conexión de clientes Wi-Fi (%d)" % (responder, total),
            detail=(
                "%s respondió con error a %d intentos de autenticación o asociación de %d "
                "cliente(s): %s." % (responder, total, len(who), es)
            ),
            title_en="%s refuses Wi-Fi clients (%d)" % (responder, total),
            detail_en=(
                "%s answered %d authentication or association attempts from %d client(s) with "
                "an error: %s." % (responder, total, len(who), en)
            ),
            evidence={"responder": responder, "refusals": total, "clients": who[:20],
                      "by_status": [{"frame": kind, "status": code, "count": n} for (kind, code), n in ordered[:10]]},
        ))
    return issues


def _floods(wifi) -> List[Issue]:
    peaks: Dict[str, int] = {}
    for (sender, _second), count in wifi.deauth_seconds.items():
        peaks[sender] = max(peaks.get(sender, 0), count)
    issues: List[Issue] = []
    for sender, peak in sorted(peaks.items()):
        if peak < config.WIFI_DEAUTH_FLOOD_PER_S:
            continue
        issues.append(Issue(
            id="wifi-deauth-flood-%s" % sender,
            type="wifi_deauth_flood",
            severity="critical",
            title="Ráfaga de desautenticaciones desde %s (%d por segundo)" % (sender, peak),
            detail=(
                "%s envió hasta %d desautenticaciones en un segundo. Un punto de acceso no hace "
                "eso en uso normal: suele ser un ataque de desautenticación (alguien que suplanta "
                "la MAC del AP para echar a los clientes) o un sistema WIPS conteniendo un AP "
                "pirata. Con WPA3 o 802.11w (PMF) obligatorio estas tramas falsas se ignoran."
                % (sender, peak)
            ),
            title_en="Burst of deauthentications from %s (%d per second)" % (sender, peak),
            detail_en=(
                "%s sent up to %d deauthentications in one second. An access point does not do "
                "that in normal use: usually a deauthentication attack (someone spoofing the AP's "
                "MAC to kick clients off) or a WIPS containing a rogue AP. With WPA3 or mandatory "
                "802.11w (PMF) such forged frames are ignored." % (sender, peak)
            ),
            evidence={"sender": sender, "peak_per_second": peak},
        ))
    return issues


def detect(state) -> List[Issue]:
    wifi = state.wifi
    if not wifi.disconnects and not wifi.refusals:
        return []
    floods = _floods(wifi)
    flooding = {issue.evidence["sender"] for issue in floods}
    return floods + _disconnects(wifi, flooding) + _refusals(wifi)
