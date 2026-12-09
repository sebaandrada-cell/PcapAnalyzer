"""Windows logon failures seen in the server's answer (Kerberos, SMB2, LDAP).

Two findings per server: account problems (wrong password, unknown user,
locked, disabled or expired account, logon restrictions) and configuration
problems (clock skew, unsupported encryption type, unknown SPN, service ticket
that cannot be decrypted, LDAP signing required). Evidence never names users,
only how many distinct ones failed (see analysis/winauth.py).
"""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..analysis import winauth as wa
from ..models import Issue

REASON_ES = {
    wa.BAD_PASSWORD: "contraseña incorrecta",
    wa.LOGON_FAILURE: "usuario o contraseña incorrectos",
    wa.UNKNOWN_USER: "usuario inexistente",
    wa.LOCKED: "cuenta bloqueada",
    wa.DISABLED: "cuenta deshabilitada",
    wa.REVOKED: "cuenta deshabilitada, bloqueada o caducada",
    wa.PASSWORD_EXPIRED: "contraseña caducada o que hay que cambiar",
    wa.ACCOUNT_EXPIRED: "cuenta caducada",
    wa.RESTRICTED: "fuera de horario, equipo o tipo de inicio de sesión permitido",
    wa.CLOCK_SKEW: "reloj desfasado (más de 5 min con el controlador de dominio)",
    wa.ETYPE: "tipo de cifrado no admitido (RC4/AES)",
    wa.SPN_UNKNOWN: "SPN desconocido",
    wa.TICKET_REJECTED: "el servicio no puede descifrar el ticket (SPN duplicado o contraseña "
                        "de la cuenta de equipo desincronizada)",
    wa.LDAP_SIGNING: "el servidor LDAP exige firma o cifrado",
}
REASON_EN = {
    wa.BAD_PASSWORD: "wrong password",
    wa.LOGON_FAILURE: "wrong user name or password",
    wa.UNKNOWN_USER: "unknown user",
    wa.LOCKED: "account locked out",
    wa.DISABLED: "account disabled",
    wa.REVOKED: "account disabled, locked out or expired",
    wa.PASSWORD_EXPIRED: "password expired or must be changed",
    wa.ACCOUNT_EXPIRED: "account expired",
    wa.RESTRICTED: "outside the allowed hours, workstations or logon type",
    wa.CLOCK_SKEW: "clock skew (more than 5 min from the domain controller)",
    wa.ETYPE: "encryption type not supported (RC4/AES)",
    wa.SPN_UNKNOWN: "unknown SPN",
    wa.TICKET_REJECTED: "the service cannot decrypt the ticket (duplicate SPN or out-of-sync "
                        "computer account password)",
    wa.LDAP_SIGNING: "the LDAP server requires signing or encryption",
}
_GUESSES = (wa.BAD_PASSWORD, wa.LOGON_FAILURE, wa.UNKNOWN_USER)


def _listing(reasons: Dict[str, int], names: Dict[str, str]) -> str:
    return ", ".join("%s (%d)" % (names[r], n) for r, n in reasons.items())


def _evidence(server: str, entry: wa.WinAuthServer, reasons: Dict[str, int]) -> dict:
    return {
        "server": server,
        "reasons": reasons,
        "count": sum(reasons.values()),
        "protocols": sorted(entry.protocols),
        "clients": sorted(entry.clients)[:5],
        "client_count": len(entry.clients),
        "users": len(entry.users),
    }


def _account_issue(server: str, entry: wa.WinAuthServer) -> List[Issue]:
    reasons = wa.split(entry, wa.ACCOUNT_REASONS)
    guesses = sum(n for r, n in reasons.items() if r in _GUESSES)
    states = sum(n for r, n in reasons.items() if r not in _GUESSES)
    if not states and guesses < config.WINAUTH_FAILURE_MIN:
        return []
    total = guesses + states
    critical = len(entry.users) >= config.WINAUTH_CRIT_USERS
    protocols = "/".join(sorted(entry.protocols))
    clients = len(entry.clients)
    if critical:
        cause_es = ("Fallan %d usuarios distintos contra el mismo servidor: o alguien prueba "
                    "contraseñas contra muchas cuentas (password spraying) o un servicio "
                    "dejó de autenticar para todos." % len(entry.users))
        cause_en = ("%d distinct users fail against the same server: either someone is trying "
                    "passwords against many accounts (password spraying) or a service stopped "
                    "authenticating for everyone." % len(entry.users))
    elif reasons.get(wa.LOCKED) or reasons.get(wa.REVOKED):
        cause_es = ("Una cuenta bloqueada suele venir de una contraseña antigua guardada en un "
                    "móvil, una unidad de red o un servicio que sigue reintentando.")
        cause_en = ("A locked-out account usually comes from an old password saved on a phone, "
                    "a mapped drive or a service that keeps retrying.")
    else:
        cause_es = ("Busca en el visor de eventos del controlador de dominio los eventos 4771 y "
                    "4625 de esos equipos para ver qué cuenta falla.")
        cause_en = ("Look up events 4771 and 4625 for those computers in the domain "
                    "controller's event log to see which account fails.")
    return [Issue(
        id="windows-logon-failure-%s" % server,
        type="windows_logon_failure",
        severity="critical" if critical else "warning",
        title="Inicios de sesión de Windows rechazados por %s (%d)" % (server, total),
        detail=(
            "%s respondió %d veces con un error de inicio de sesión (%s) a %d equipo(s): %s. %s"
            % (server, total, protocols, clients, _listing(reasons, REASON_ES), cause_es)
        ),
        title_en="Windows logons rejected by %s (%d)" % (server, total),
        detail_en=(
            "%s answered %d times with a logon error (%s) to %d computer(s): %s. %s"
            % (server, total, protocols, clients, _listing(reasons, REASON_EN), cause_en)
        ),
        conversation=None,
        evidence=_evidence(server, entry, reasons),
    )]


def _config_issue(server: str, entry: wa.WinAuthServer) -> List[Issue]:
    reasons = wa.split(entry, wa.CONFIG_REASONS)
    if reasons.get(wa.SPN_UNKNOWN, 0) < config.WINAUTH_SPN_MIN:
        reasons.pop(wa.SPN_UNKNOWN, None)
    if not reasons:
        return []
    only_spn = set(reasons) == {wa.SPN_UNKNOWN}
    total = sum(reasons.values())
    steps_es, steps_en = [], []
    if wa.CLOCK_SKEW in reasons:
        steps_es.append("sincroniza la hora del equipo con el dominio (w32tm /resync)")
        steps_en.append("sync the computer's time with the domain (w32tm /resync)")
    if wa.ETYPE in reasons:
        steps_es.append("revisa los tipos de cifrado admitidos de la cuenta (msDS-SupportedEncryptionTypes) "
                        "y si el equipo o el servicio solo sabe RC4")
        steps_en.append("check the account's supported encryption types (msDS-SupportedEncryptionTypes) "
                        "and whether the computer or service only knows RC4")
    if wa.SPN_UNKNOWN in reasons:
        steps_es.append("registra el SPN del servicio (setspn -Q para buscarlo); mientras falte, "
                        "el cliente cae a NTLM")
        steps_en.append("register the service SPN (setspn -Q to look it up); while it is missing "
                        "the client falls back to NTLM")
    if wa.TICKET_REJECTED in reasons:
        steps_es.append("busca SPN duplicados (setspn -X) o vuelve a unir el equipo al dominio")
        steps_en.append("look for duplicate SPNs (setspn -X) or rejoin the computer to the domain")
    if wa.LDAP_SIGNING in reasons:
        steps_es.append("configura la aplicación para usar LDAPS o LDAP con firma en vez de un bind simple")
        steps_en.append("configure the application to use LDAPS or signed LDAP instead of a simple bind")
    return [Issue(
        id="windows-auth-misconfig-%s" % server,
        type="windows_auth_misconfig",
        severity="info" if only_spn else "warning",
        title="Errores de configuración de Kerberos/LDAP con %s (%d)" % (server, total),
        detail=(
            "%s respondió con errores que no dependen de la contraseña: %s. Qué hacer: %s."
            % (server, _listing(reasons, REASON_ES), "; ".join(steps_es))
        ),
        title_en="Kerberos/LDAP configuration errors with %s (%d)" % (server, total),
        detail_en=(
            "%s answered with errors unrelated to the password: %s. What to do: %s."
            % (server, _listing(reasons, REASON_EN), "; ".join(steps_en))
        ),
        conversation=None,
        evidence=_evidence(server, entry, reasons),
    )]


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for server, entry in sorted(state.winauth.servers.items()):
        issues.extend(_account_issue(server, entry))
        issues.extend(_config_issue(server, entry))
    return issues
