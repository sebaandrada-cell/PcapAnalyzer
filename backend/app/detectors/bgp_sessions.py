"""BGP sessions that go down, with the reason one of the routers gives (RFC 4271
NOTIFICATION, RFC 4486 Cease subcodes), or that keep starting again."""
from __future__ import annotations

from typing import List, Tuple

from .. import config
from ..models import Issue

_CEASE, _ON_PURPOSE = 6, {2, 3, 4, 6}  # shutdown, peer removed, reset, configuration change
_COLLISION = 7  # both routers dialled at once: one of the two connections is closed

_REASONS = {
    (1, 0): ("mensaje BGP dañado", "damaged BGP message",
             "Mira el MTU y los errores del enlace.", "Check the MTU and the errors on the link."),
    (2, 0): ("no acepta los parámetros del OPEN", "it rejects the OPEN parameters",
             "Compara la configuración de los dos vecinos.", "Compare the configuration of both neighbours."),
    (2, 2): ("número de AS incorrecto", "wrong AS number",
             "El AS remoto configurado en un lado no es el que usa el otro.",
             "The remote AS configured on one side is not the one the other side uses."),
    (2, 3): ("identificador de router no válido", "bad router identifier",
             "Los dos vecinos pueden tener el mismo router-id.", "Both neighbours may share the same router-id."),
    (2, 6): ("hold time no aceptable", "unacceptable hold time",
             "Pon temporizadores compatibles en los dos lados.", "Set compatible timers on both sides."),
    (2, 7): ("capacidad no admitida", "unsupported capability",
             "Desactiva en un lado la familia o capacidad que el otro no conoce.",
             "Turn off the address family or capability the other side does not know."),
    (3, 0): ("ruta con atributos no válidos", "route with invalid attributes",
             "Una ruta recibida tira toda la sesión: busca cuál en el log del router.",
             "One received route takes the whole session down: find it in the router log."),
    (4, 0): ("caducó el hold timer", "hold timer expired",
             "Dejaron de llegar los keepalive: pérdida en el enlace, CPU del router al límite o un "
             "MTU que no deja pasar los UPDATE grandes.",
             "The keepalives stopped arriving: loss on the link, a router short of CPU, or an MTU "
             "that does not let large UPDATEs through."),
    (5, 0): ("mensaje inesperado", "unexpected message",
             "Compara las versiones de software de los dos routers.",
             "Compare the software versions of both routers."),
    (6, 0): ("el router cierra la sesión", "the router closes the session",
             "El motivo exacto está en su log.", "The exact reason is in its log."),
    (6, 1): ("máximo de prefijos superado", "maximum number of prefixes reached",
             "El vecino anuncia más rutas de las permitidas: puede ser una fuga de rutas o un límite corto.",
             "The neighbour announces more routes than allowed: a route leak, or a limit set too low."),
    (6, 2): ("apagada por un administrador", "shut down by an administrator",
             "Alguien ha desactivado la sesión.", "Someone has disabled the session."),
    (6, 3): ("vecino borrado de la configuración", "neighbour removed from the configuration",
             "Alguien ha quitado este vecino.", "Someone has removed this neighbour."),
    (6, 4): ("reiniciada por un administrador", "reset by an administrator",
             "Alguien ha reiniciado la sesión.", "Someone has reset the session."),
    (6, 5): ("conexión rechazada", "connection rejected",
             "El router no espera a este vecino, o ya tiene otra sesión con él.",
             "The router does not expect this neighbour, or already has a session with it."),
    (6, 6): ("cambio de configuración", "configuration change",
             "Alguien ha cambiado la configuración de BGP.", "Someone has changed the BGP configuration."),
    (6, 8): ("sin recursos", "out of resources",
             "El router va corto de memoria.", "The router is short of memory."),
    (6, 9): ("reinicio completo", "hard reset",
             "El router fuerza un reinicio completo de la sesión.", "The router forces a full session restart."),
    (6, 10): ("BFD da el enlace por caído", "BFD declares the link down",
              "Busca el corte en el enlace, no en BGP.", "Look for the outage on the link, not in BGP."),
}
_UNKNOWN = ("motivo no reconocido", "unrecognised reason",
            "Busca el código en el log del router.", "Look the code up in the router log.")


def _reason(code: int, subcode: int) -> Tuple[str, str, str, str]:
    return _REASONS.get((code, subcode)) or _REASONS.get((code, 0)) or _UNKNOWN


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for (peer_a, peer_b), peers in sorted(state.requests.bgp.items()):
        told = {key: n for key, n in peers.notifications.items() if key[1:] != (_CEASE, _COLLISION)}
        sessions = len(peers.sessions)
        if not told and sessions < config.BGP_FLAP_MIN_SESSIONS:
            continue
        evidence = {"peer_a": peer_a, "peer_b": peer_b, "sessions": sessions}
        again_es = " En la captura la sesión arranca %d veces." % sessions if sessions > 1 else ""
        again_en = " In the capture the session starts %d times." % sessions if sessions > 1 else ""
        if told:
            (speaker, code, subcode), times = max(told.items(), key=lambda kv: (kv[1], kv[0]))
            other = peer_b if speaker == peer_a else peer_a
            es, en, hint_es, hint_en = _reason(code, subcode)
            on_purpose = all(c == _CEASE and s in _ON_PURPOSE for _, c, s in told)
            evidence.update(notified_by=speaker, code=code, subcode=subcode,
                            notifications=sum(told.values()))
            title, title_en = "Sesión BGP caída: %s" % es, "BGP session down: %s" % en
            detail = "%s cierra la sesión BGP con %s: %s (código %d/%d, %d %s). %s%s" % (
                speaker, other, es, code, subcode, times, "vez" if times == 1 else "veces", hint_es, again_es)
            detail_en = "%s closes the BGP session with %s: %s (code %d/%d, %d %s). %s%s" % (
                speaker, other, en, code, subcode, times, "time" if times == 1 else "times", hint_en, again_en)
        else:
            on_purpose = False
            title = "Sesión BGP que se reinicia (%d veces)" % sessions
            title_en = "BGP session that keeps restarting (%d times)" % sessions
            detail = ("%s y %s abren la sesión BGP %d veces sin que ninguno mande el motivo. Suele ser la "
                      "conexión TCP la que se corta: un firewall en medio, un enlace que cae o un router "
                      "que reinicia el proceso." % (peer_a, peer_b, sessions))
            detail_en = ("%s and %s open the BGP session %d times and neither sends a reason. Usually it is "
                         "the TCP connection that breaks: a firewall in between, a link that drops or a "
                         "router restarting the process." % (peer_a, peer_b, sessions))
        issues.append(Issue(
            id="bgp-session-%d" % len(issues), type="bgp_session_down",
            severity="warning" if on_purpose else "critical",
            title=title, detail=detail, title_en=title_en, detail_en=detail_en,
            conversation="%s <-> %s" % (peer_a, peer_b), evidence=evidence))
    return issues
