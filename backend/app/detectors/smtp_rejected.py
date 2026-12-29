"""Mail a server refuses, with the reason behind its reply code (RFC 5321, RFC 3463).

Only the codes are read: never an address or the text of the reply.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue

_MAX_REASONS = 5

_AUTH = ("usuario o contraseña no válidos", "wrong user name or password",
         "Actualiza la contraseña en el equipo o la aplicación que envía, o usa una contraseña de "
         "aplicación si la cuenta tiene doble factor.",
         "Update the password on the device or application that sends, or use an app password if the "
         "account has two-factor authentication.")
_NEEDS_AUTH = ("pide autenticación o cifrado antes de aceptar correo", "it wants authentication or "
               "encryption before taking mail",
               "Activa STARTTLS y el usuario en quien envía, normalmente por el puerto 587.",
               "Turn on STARTTLS and the user name on the sender, usually on port 587.")
_POLICY = ("no permite este envío (política o relay)", "it does not allow this mail (policy or relay)",
           "Puede que no reenvíe correo de esta IP (autorízala en su conector o usa una cuenta "
           "autenticada) o que la IP o el mensaje le parezcan sospechosos (mira listas negras, SPF y DKIM).",
           "It may not relay mail for this address (allow it in its connector or use an authenticated "
           "account), or it may distrust the address or the message (check blocklists, SPF and DKIM).")
_MAILBOX = ("el buzón no existe o no está disponible", "the mailbox does not exist or is not available",
            "Revisa la dirección de destino con quien envía.", "Check the recipient address with the sender.")
_FULL = ("buzón lleno o mensaje demasiado grande", "mailbox full or message too large",
         "Libera espacio en el buzón o sube el tamaño máximo de mensaje.",
         "Free space in the mailbox or raise the maximum message size.")
_REPUTATION = ("transacción rechazada", "transaction rejected",
               "Suele ser reputación de la IP o contenido: mira las listas negras, SPF, DKIM y DMARC.",
               "Usually IP reputation or content: check the blocklists, SPF, DKIM and DMARC.")
_BUSY = ("servidor no disponible o límite de conexiones", "server not available or connection limit",
         "Mira la carga del servidor y si limita los envíos de esta IP.",
         "Check the server load and whether it limits this address.")
_LATER = ("rechazo temporal: que lo intente más tarde", "temporary refusal: try again later",
          "Lo normal es una lista gris: el siguiente intento entra. Si se repite durante horas, mira el "
          "log del servidor.",
          "Usually greylisting: the next try goes through. If it lasts for hours, check the server log.")
_OTHER = ("orden no aceptada", "command not accepted",
          "Mira la conversación: el cliente manda algo que el servidor no admite.",
          "Look at the conversation: the client sends something the server does not support.")

_BY_CODE = {
    421: _BUSY, 450: _LATER, 451: _LATER, 452: _FULL, 454: _NEEDS_AUTH, 530: _NEEDS_AUTH, 534: _AUTH,
    535: _AUTH, 538: _NEEDS_AUTH, 550: _MAILBOX, 551: _MAILBOX, 552: _FULL, 553: _MAILBOX, 554: _REPUTATION,
}
# Second and third digits of the enhanced code: more precise than the reply code.
_BY_ENHANCED = {"1": _MAILBOX, "2": _MAILBOX, "7": _POLICY}


def _reason(code: int, enhanced: str) -> Tuple[str, str, str, str]:
    if enhanced and code not in (421, 454, 530, 534, 535, 538):
        subject = enhanced.split(".", 1)[1]
        if subject in ("2.2", "2.3", "3.4"):
            return _FULL
        if code >= 500 and subject.split(".")[0] in _BY_ENHANCED:
            return _BY_ENHANCED[subject.split(".")[0]]
    return _BY_CODE.get(code, _LATER if code < 500 else _OTHER)


def detect(state) -> List[Issue]:
    servers: Dict[str, list] = {}
    for (server, code, enhanced, command), refusal in state.requests.smtp.items():
        servers.setdefault(server, []).append((refusal.count, code, enhanced, command, refusal))
    issues: List[Issue] = []
    for server, rows in sorted(servers.items()):
        rows.sort(key=lambda r: (-r[0], r[1], r[2], r[3]))
        total = sum(r[0] for r in rows)
        permanent = [r for r in rows if r[1] >= 500]
        _, code, enhanced, command, _ = (permanent or rows)[0]
        es, en, hint_es, hint_en = _reason(code, enhanced)
        # One wrong recipient is everyday mail; a refused login or relay is not.
        blocking = any(_reason(r[1], r[2]) in (_AUTH, _NEEDS_AUTH, _POLICY, _REPUTATION) for r in permanent)
        shown = "%d%s" % (code, " " + enhanced if enhanced else "")
        clients = sorted({c for r in rows for c in r[4].clients})
        streams = sorted({s for r in rows for s in r[4].streams})
        issues.append(Issue(
            id="smtp-rejected-%d" % len(issues),
            type="smtp_rejected",
            severity="warning" if blocking or total >= config.SMTP_REJECT_WARN else "info",
            title="El servidor de correo %s rechaza envíos (%s)" % (server, shown),
            detail="%d %s de %s a %s. El principal, %s%s: %s. %s" % (
                total, "rechazo" if total == 1 else "rechazos", server, ", ".join(clients[:3]), shown,
                " tras %s" % command if command else "", es, hint_es),
            title_en="Mail server %s refuses mail (%s)" % (server, shown),
            detail_en="%d %s from %s to %s. The main one, %s%s: %s. %s" % (
                total, "refusal" if total == 1 else "refusals", server, ", ".join(clients[:3]), shown,
                " after %s" % command if command else "", en, hint_en),
            conversation="%s <-> %s" % (clients[0], server) if len(clients) == 1 else server,
            evidence={"server": server, "clients": clients[:10], "rejections": total,
                      "reasons": [{"code": r[1], "enhanced": r[2], "command": r[3], "count": r[0]}
                                  for r in rows[:_MAX_REASONS]],
                      "stream_ids": streams[:10], "conversations": len(streams)},
        ))
    return issues
