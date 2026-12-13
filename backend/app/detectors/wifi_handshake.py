"""Wi-Fi 4-way handshakes that never finish, per access point and client.

In WPA2/WPA3 the access point sends message 1, the client answers with
message 2 signed with a key derived from the passphrase (or from the 802.1X
session), and only if that signature checks out does the access point send
message 3. An access point that answers message 2 by starting over with a new
message 1, again and again, is rejecting the signature: with a PSK network
that is almost always a wrong passphrase on the client. A client that never
answers message 1 is out of range, asleep or does not like the offered
cipher (or the capture did not hear it).

Only the Key Information bits are read, never the nonces or the MIC.
Threshold WIFI_HANDSHAKE_FAIL_MIN is provisional.
"""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def _counts(hs):
    """Failures including the attempt still open when the capture ended."""
    failed = hs.failed_after_m2 + (1 if hs.last == 2 else 0)
    unanswered = hs.unanswered_m1 + (1 if hs.last == 1 else 0)
    return failed, unanswered


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for (ap, client), hs in sorted(state.wifi.handshakes.items()):
        failed, unanswered = _counts(hs)
        completed = hs.messages[3]
        evidence = {"access_point": ap, "client": client, "failed_after_message_2": failed,
                    "unanswered_message_1": unanswered, "completed": completed,
                    "messages": {"m%d" % (n + 1): c for n, c in enumerate(hs.messages)}}
        if failed >= config.WIFI_HANDSHAKE_FAIL_MIN:
            later_ok = completed > 0
            issues.append(Issue(
                id="wifi-handshake-%s-%s" % (ap, client),
                type="wifi_handshake_failure",
                severity="info" if later_ok else "warning",
                title="%s no supera el 4-way handshake con %s (%d intentos)" % (client, ap, failed),
                detail=(
                    "El punto de acceso %s rechazó %d veces el mensaje 2 de %s: tras recibirlo vuelve "
                    "a empezar con un mensaje 1 en vez de mandar el 3. Eso pasa cuando la clave con "
                    "la que el cliente firma no coincide con la del AP: en una red con contraseña "
                    "(PSK), casi siempre una contraseña mal escrita o cambiada en el AP; con 802.1X, "
                    "un fallo entre el AP y el RADIUS al pasar la clave.%s"
                    % (ap, failed, client,
                       " Al final sí completó %d handshake(s), así que el cliente acabó entrando."
                       % completed if later_ok else
                       " No llegó a completar ninguno: el equipo se queda sin conexión.")
                ),
                title_en="%s fails the 4-way handshake with %s (%d attempts)" % (client, ap, failed),
                detail_en=(
                    "Access point %s rejected message 2 from %s %d times: after receiving it, it "
                    "starts over with message 1 instead of sending message 3. That happens when the "
                    "key the client signs with does not match the AP's: on a passphrase (PSK) "
                    "network, almost always a mistyped passphrase or one changed on the AP; with "
                    "802.1X, a failure passing the key between the AP and RADIUS.%s"
                    % (ap, client, failed,
                       " It did complete %d handshake(s) in the end, so the client got in."
                       % completed if later_ok else
                       " It never completed one: the device stays offline.")
                ),
                evidence=evidence,
            ))
        elif unanswered >= config.WIFI_HANDSHAKE_FAIL_MIN and not completed:
            issues.append(Issue(
                id="wifi-handshake-%s-%s" % (ap, client),
                type="wifi_handshake_failure",
                severity="info",
                title="%s no responde al 4-way handshake de %s (%d veces)" % (client, ap, unanswered),
                detail=(
                    "%s envió %d veces el mensaje 1 del handshake a %s sin recibir el mensaje 2. "
                    "El cliente puede estar lejos o en ahorro de energía, o no admitir el cifrado "
                    "que ofrece el AP. También puede que el adaptador que capturaba no oyera al "
                    "cliente: si la captura se hizo lejos de él, repítela a su lado."
                    % (ap, unanswered, client)
                ),
                title_en="%s does not answer the 4-way handshake from %s (%d times)" % (client, ap, unanswered),
                detail_en=(
                    "%s sent handshake message 1 to %s %d times without getting message 2 back. The "
                    "client may be far away or in power save, or may not support the cipher the AP "
                    "offers. The capturing adapter may also have missed the client: if it was far "
                    "from it, capture again next to it." % (ap, client, unanswered)
                ),
                evidence=evidence,
            ))
    return issues
