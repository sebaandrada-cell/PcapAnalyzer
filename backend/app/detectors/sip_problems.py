"""SIP: calls that fail, INVITEs nobody answers and phones that cannot register.

Only status codes, methods and addresses are used (analysis/voip.py): no
phone number, user name or Call-ID reaches the result. Answers that are part
of normal use are left out: 401/407 (the digest challenge before the real
request), 486 busy, 487 cancelled by the caller, 600/603 declined.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue

USER_CODES = frozenset({486, 487, 600, 603})
AUTH_CHALLENGES = frozenset({401, 407})

# code -> (Spanish hint, English hint)
REASONS: Dict[int, Tuple[str, str]] = {
    401: ("credenciales SIP rechazadas: el teléfono o la centralita no se autentica",
          "SIP credentials rejected: the phone or PBX does not authenticate"),
    407: ("credenciales SIP rechazadas por el proxy", "SIP credentials rejected by the proxy"),
    403: ("llamada prohibida: destino bloqueado, permisos de la extensión o IP no autorizada en el proveedor",
          "call forbidden: blocked destination, extension permissions or an IP the provider does not allow"),
    404: ("el número o la extensión no existe", "the number or extension does not exist"),
    408: ("el servidor no obtuvo respuesta a tiempo", "the server got no answer in time"),
    480: ("el destino no está disponible (teléfono sin registrar o desconectado)",
          "the destination is unavailable (phone not registered or offline)"),
    484: ("número incompleto: revisa el plan de marcación", "incomplete number: check the dial plan"),
    488: ("no hay códec en común entre los dos extremos (SDP)", "the two ends share no codec (SDP)"),
    500: ("error interno del servidor SIP", "internal error in the SIP server"),
    502: ("la pasarela recibió una respuesta inválida del siguiente salto", "the gateway got a bad answer from the next hop"),
    503: ("servicio no disponible: troncal caída, sin canales libres o servidor sobrecargado",
          "service unavailable: trunk down, no free channels or server overloaded"),
    504: ("la pasarela no obtuvo respuesta del siguiente salto", "the gateway got no answer from the next hop"),
}


# REGISTER answers mean something else for the same code.
REGISTER_REASONS: Dict[int, Tuple[str, str]] = {
    403: ("usuario o contraseña SIP incorrectos, o IP no autorizada en el proveedor",
          "wrong SIP user or password, or an IP the provider does not allow"),
    404: ("el usuario o la extensión no existe en el registrador", "the user or extension does not exist on the registrar"),
}


def _reason(code: int, register: bool = False) -> Tuple[str, str]:
    if register and code in REGISTER_REASONS:
        return REGISTER_REASONS[code]
    if code in REASONS:
        return REASONS[code]
    if code >= 500:
        return ("error del servidor SIP o del proveedor", "SIP server or provider error")
    return ("respuesta de error SIP", "SIP error response")


def _failed_calls(voip) -> List[Issue]:
    calls = list(voip.calls.values())
    # The outcome of a call is its last final answer; a 401/407 last means the
    # phone never got past authentication.
    failed: Dict[Tuple[str, int], list] = {}
    answered = user_ended = 0
    for call in calls:
        if not call.final_codes:
            continue
        last = call.final_codes[-1]
        if last < 300:
            answered += 1
        elif last in USER_CODES:
            user_ended += 1
        else:
            failed.setdefault((call.server, last), []).append(call)
    if not failed:
        return []
    total_failed = sum(len(v) for v in failed.values())
    with_outcome = answered + user_ended + total_failed
    pct = 100.0 * total_failed / with_outcome if with_outcome else 0.0
    critical = total_failed >= config.SIP_FAIL_CRIT_MIN and pct >= config.SIP_FAIL_CRIT_PCT
    groups = sorted(failed.items(), key=lambda item: -len(item[1]))
    lines_es = ["%d con %d (%s) desde %s" % (len(v), code, _reason(code)[0], server)
                for (server, code), v in groups[:6]]
    lines_en = ["%d with %d (%s) from %s" % (len(v), code, _reason(code)[1], server)
                for (server, code), v in groups[:6]]
    return [Issue(
        id="sip-call-failures",
        type="sip_call_failures",
        severity="critical" if critical else "warning",
        title="Llamadas SIP que no se establecen (%d)" % total_failed,
        detail=(
            "%d de %d llamadas con respuesta final fallan (%.0f %%): %s. No cuentan las "
            "ocupadas, rechazadas por el usuario ni canceladas por quien llama."
            % (total_failed, with_outcome, pct, "; ".join(lines_es))
        ),
        title_en="SIP calls that fail to connect (%d)" % total_failed,
        detail_en=(
            "%d of %d calls with a final answer failed (%.0f%%): %s. Busy, declined and "
            "caller-cancelled calls are not counted."
            % (total_failed, with_outcome, pct, "; ".join(lines_en))
        ),
        evidence={
            "failed_calls": total_failed, "answered_calls": answered, "user_ended_calls": user_ended,
            "by_server_and_code": [
                {"server": server, "code": code, "calls": len(v)} for (server, code), v in groups[:20]
            ],
        },
    )]


def _no_response(voip, capture_end) -> List[Issue]:
    silent: Dict[str, list] = {}
    for call in voip.calls.values():
        if call.responses:
            continue
        waited = (capture_end - call.first_invite_ts) if capture_end is not None else 0.0
        if call.invites >= 2 or waited >= config.SIP_NO_RESPONSE_S:
            silent.setdefault(call.server, []).append(call)
    issues: List[Issue] = []
    for server, calls in sorted(silent.items(), key=lambda item: -len(item[1])):
        resends = sum(c.invites - 1 for c in calls)
        callers = sorted({c.caller for c in calls})
        issues.append(Issue(
            id="sip-no-response-%s" % server,
            type="sip_no_response",
            severity="warning",
            title="%s no responde a las llamadas SIP (%d)" % (server, len(calls)),
            detail=(
                "%s no contestó a %d llamada(s) de %s, ni siquiera con 100 Trying, aunque el "
                "INVITE se reenvió %d vez/veces. Suele ser un firewall o NAT que no deja pasar el "
                "SIP, el SIP ALG del router o una IP o un puerto del proveedor mal configurados."
                % (server, len(calls), ", ".join(callers[:5]), resends)
            ),
            title_en="%s does not answer SIP calls (%d)" % (server, len(calls)),
            detail_en=(
                "%s did not answer %d call(s) from %s, not even with 100 Trying, although the "
                "INVITE was resent %d time(s). Usually a firewall or NAT dropping SIP, the router's "
                "SIP ALG, or a wrong provider IP or port."
                % (server, len(calls), ", ".join(callers[:5]), resends)
            ),
            evidence={"server": server, "invites_unanswered": len(calls), "resends": resends,
                      "callers": callers[:20]},
        ))
    return issues


def _register_failures(voip) -> List[Issue]:
    issues: List[Issue] = []
    for (server, code), count in sorted(voip.register_failures.items(), key=lambda item: -item[1]):
        clients = sorted(voip.register_clients.get((server, code), set()))
        es, en = _reason(code, register=True)
        issues.append(Issue(
            id="sip-register-%s-%d" % (server, code),
            type="sip_register_failure",
            severity="warning",
            title="Teléfonos que no se registran en %s (%d)" % (server, code),
            detail=(
                "%s respondió %d a %d REGISTER (%s), de %d equipo(s): %s. Un teléfono sin "
                "registrar no recibe llamadas." % (server, code, count, es, len(clients), ", ".join(clients[:5]))
            ),
            title_en="Phones failing to register with %s (%d)" % (server, code),
            detail_en=(
                "%s answered %d to %d REGISTER request(s) (%s), from %d device(s): %s. A phone "
                "that is not registered does not receive calls."
                % (server, code, count, en, len(clients), ", ".join(clients[:5]))
            ),
            evidence={"registrar": server, "code": code, "answers": count, "clients": clients[:20]},
        ))
    return issues


def detect(state) -> List[Issue]:
    voip = state.voip
    if not voip.calls and not voip.register_failures:
        return []
    return _failed_calls(voip) + _no_response(voip, state.last_ts) + _register_failures(voip)
