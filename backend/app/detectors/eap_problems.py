"""802.1X / EAP failures: method mismatch, EAP-Failure on the port, devices
without a supplicant and EAPOL-Start nobody answers.

EAP-Failure carried inside RADIUS is already part of ``radius_access_reject``;
here only what the capture shows on the access side (EAPOL) is reported, plus
method refusals (Legacy Nak) from either side.
"""
from __future__ import annotations

from collections import Counter
from typing import List

from .. import config
from ..analysis.auth import method_name
from ..models import Issue


def _method_rejected(naks) -> List[Issue]:
    if not naks:
        return []
    # A capture that sees both the port and the RADIUS link shows each Nak twice.
    by_transport = Counter(n.transport for n in naks)
    transport = max(by_transport, key=lambda name: by_transport[name])
    chosen = [n for n in naks if n.transport == transport]
    proposed = sorted({method_name(n.proposed) for n in chosen if n.proposed})
    desired = sorted({method_name(n.desired) for n in chosen if n.desired})
    offered_es = ", ".join(proposed) or "no visible en la captura"
    offered_en = ", ".join(proposed) or "not visible in the capture"
    wanted = ", ".join(desired) or "-"
    return [Issue(
        id="eap-method-rejected",
        type="eap_method_rejected",
        severity="warning",
        title="Clientes rechazaron el método EAP propuesto (Nak: %d)" % len(chosen),
        detail=(
            "El cliente respondió Legacy Nak (%d): no acepta el método que propuso el "
            "servidor (%s) y pide otro (%s). El perfil del suplicante (Windows, Intune, GPO, "
            "perfil Wi-Fi) y la política del servidor RADIUS no comparten método: alinéalos o "
            "habilita en el servidor el método que pide el cliente."
            % (len(chosen), offered_es, wanted)
        ),
        title_en="Clients refused the proposed EAP method (Nak: %d)" % len(chosen),
        detail_en=(
            "The client answered Legacy Nak (%d): it does not accept the method the "
            "server proposed (%s) and asks for another (%s). The supplicant profile (Windows, "
            "Intune, GPO, Wi-Fi profile) and the RADIUS server policy share no method: align "
            "them or enable on the server the method the client asks for."
            % (len(chosen), offered_en, wanted)
        ),
        conversation=None,
        evidence={"count": len(chosen), "proposed": proposed, "desired": desired,
                  "seen_on": transport},
    )]


def _failures(sessions) -> List[Issue]:
    failed = [s for s in sessions if s.failures]
    if not failed:
        return []
    supplicants = sorted(s.supplicant for s in failed)
    methods = Counter(method_name(s.method) for s in failed if s.method)
    method_es = (" Método: %s." % ", ".join(sorted(methods))) if methods else ""
    method_en = (" Method: %s." % ", ".join(sorted(methods))) if methods else ""
    return [Issue(
        id="eap-failure",
        type="eap_failure",
        severity="warning",
        title="Autenticación 802.1X fallida (EAP-Failure: %d equipo(s))" % len(failed),
        detail=(
            "%d equipo(s) recibieron EAP-Failure del switch o punto de acceso (%s).%s El "
            "servidor RADIUS denegó el acceso: credenciales o certificado del cliente, "
            "certificado del servidor no confiable para el cliente, o política. Mira el log del "
            "servidor RADIUS a esa hora para el motivo."
            % (len(failed), ", ".join(supplicants[:3]), method_es)
        ),
        title_en="802.1X authentication failed (EAP-Failure: %d device(s))" % len(failed),
        detail_en=(
            "%d device(s) received EAP-Failure from the switch or access point (%s).%s The "
            "RADIUS server denied access: client credentials or certificate, server certificate "
            "not trusted by the client, or policy. Check the RADIUS server log at that time "
            "for the reason." % (len(failed), ", ".join(supplicants[:3]), method_en)
        ),
        conversation=None,
        evidence={"count": len(failed), "supplicants": supplicants[:10],
                  "authenticators": sorted({s.authenticator for s in failed if s.authenticator})[:5],
                  "eap_methods": dict(sorted(methods.items()))},
    )]


def _silent_supplicants(sessions) -> List[Issue]:
    silent = [s for s in sessions
              if s.identity_requests >= config.EAPOL_SILENT_MIN_REQUESTS
              and s.responses == 0 and s.starts == 0]
    if not silent:
        return []
    macs = sorted(s.supplicant for s in silent)
    return [Issue(
        id="eapol-supplicant-silent",
        type="eapol_supplicant_silent",
        severity="info",
        title="Equipos que no responden a 802.1X (%d)" % len(silent),
        detail=(
            "El switch o punto de acceso pidió la identidad 802.1X a %d equipo(s) (%s) y no "
            "contestaron: no tienen suplicante 802.1X activo. Es normal en impresoras, cámaras "
            "o teléfonos que entran por MAB; si es un PC, activa el servicio de autenticación "
            "cableada (dot3svc en Windows) o su perfil."
            % (len(silent), ", ".join(macs[:3]))
        ),
        title_en="Devices that do not answer 802.1X (%d)" % len(silent),
        detail_en=(
            "The switch or access point asked %d device(s) (%s) for their 802.1X identity and "
            "they did not answer: no active 802.1X supplicant. Normal for printers, cameras or "
            "phones that use MAB; on a PC, enable the wired authentication service (dot3svc on "
            "Windows) or its profile." % (len(silent), ", ".join(macs[:3]))
        ),
        conversation=None,
        evidence={"count": len(silent), "supplicants": macs[:10],
                  "authenticators": sorted({s.authenticator for s in silent if s.authenticator})[:5]},
    )]


def _unanswered_starts(sessions) -> List[Issue]:
    ignored = [s for s in sessions
               if s.starts >= config.EAPOL_START_MIN
               and s.identity_requests == 0 and s.other_requests == 0
               and s.successes == 0 and s.failures == 0]
    if not ignored:
        return []
    macs = sorted(s.supplicant for s in ignored)
    return [Issue(
        id="eapol-start-unanswered",
        type="eapol_start_unanswered",
        severity="warning",
        title="EAPOL-Start sin respuesta (%d equipo(s))" % len(ignored),
        detail=(
            "%d equipo(s) (%s) iniciaron 802.1X con EAPOL-Start varias veces y nadie les pidió "
            "la identidad: el puerto del switch no tiene 802.1X activado (o está en modo MAB "
            "solo), o la captura no ve el tráfico del switch hacia el equipo."
            % (len(ignored), ", ".join(macs[:3]))
        ),
        title_en="EAPOL-Start with no answer (%d device(s))" % len(ignored),
        detail_en=(
            "%d device(s) (%s) started 802.1X with EAPOL-Start several times and nobody asked "
            "for their identity: the switch port does not have 802.1X enabled (or is MAB only), "
            "or the capture does not see the switch's traffic towards the device."
            % (len(ignored), ", ".join(macs[:3]))
        ),
        conversation=None,
        evidence={"count": len(ignored), "supplicants": macs[:10]},
    )]


def detect(state) -> List[Issue]:
    auth = state.auth
    sessions = list(auth.eapol.values())
    return (_method_rejected(auth.naks) + _failures(sessions)
            + _silent_supplicants(sessions) + _unanswered_starts(sessions))
