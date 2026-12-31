"""Errors a database server returns: refused logins and a server in trouble.

Seen only when the answers are not encrypted. The error number is enough to
explain them; the message, which may quote users and data, is never read.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .. import config
from ..models import Issue

_PASSWORD = ("usuario o contraseña incorrectos", "wrong user or password",
             "Revisa la cuenta en la cadena de conexión de la aplicación.",
             "Check the account in the application's connection string.")
# 18456 reaches the client with state 1 on purpose: the server hides whether it
# was the user, the password, the account or the database, and logs the real state.
_REFUSED = ("el servidor no dice el motivo al cliente", "the server does not tell the client why",
            "El motivo exacto está en el registro de errores de SQL Server (número de estado del error 18456).",
            "The exact reason is in the SQL Server error log (state number of error 18456).")
_WINDOWS = ("el servidor no puede validar ese inicio de sesión de Windows, o solo admite autenticación "
            "de Windows", "the server cannot validate that Windows login, or it only accepts Windows "
            "authentication",
            "Comprueba el dominio y su confianza con el del servidor, y el modo de autenticación de SQL Server.",
            "Check the domain and its trust with the server's, and the SQL Server authentication mode.")
_NO_DATABASE = ("la base de datos no existe o la cuenta no puede abrirla",
                "the database does not exist or the account cannot open it",
                "Comprueba el nombre de la base y los permisos de la cuenta.",
                "Check the database name and the permissions of the account.")
_ACCOUNT = ("cuenta deshabilitada, bloqueada o con la contraseña caducada",
            "account disabled, locked or with an expired password",
            "Reactívala o cambia la contraseña en el servidor.",
            "Enable it again or change the password on the server.")
_HOST = ("el servidor no admite a esa cuenta desde esta IP", "the server does not accept that account "
         "from this address",
         "Comprueba que la cuenta existe y autoriza la IP del cliente en el servidor (pg_hba.conf, "
         "usuario@host).",
         "Check that the account exists and allow the client address on the server (pg_hba.conf, user@host).")
_CONNECTIONS = ("no quedan conexiones libres", "no free connections left",
                "Busca qué aplicación no cierra las suyas antes de subir el límite.",
                "Find which application does not close its own before raising the limit.")
_LOCKS = ("bloqueos entre transacciones", "transactions blocking each other",
          "Mira qué consultas se bloquean entre sí: la red no tiene nada que ver.",
          "See which queries block each other: the network has nothing to do with it.")
_SPACE = ("sin espacio en disco o en el registro", "out of disk or log space",
          "Libera espacio en el servidor: no admite escrituras.",
          "Free space on the server: it is refusing writes.")
_STARTING = ("el servidor está arrancando o parándose", "the server is starting up or shutting down",
             "Mira en su log por qué se ha reiniciado.", "Check its log to see why it restarted.")

LOGIN = {
    ("SQL Server", "18456"): _REFUSED, ("SQL Server", "18452"): _WINDOWS,
    ("SQL Server", "4060"): _NO_DATABASE, ("SQL Server", "18470"): _ACCOUNT,
    ("SQL Server", "18486"): _ACCOUNT, ("SQL Server", "18487"): _ACCOUNT, ("SQL Server", "18488"): _ACCOUNT,
    ("MySQL", "1045"): _PASSWORD, ("MySQL", "1698"): _PASSWORD, ("MySQL", "1044"): _NO_DATABASE,
    ("MySQL", "1049"): _NO_DATABASE, ("MySQL", "1130"): _HOST, ("MySQL", "1129"): _HOST,
    ("MySQL", "1862"): _ACCOUNT, ("MySQL", "3118"): _ACCOUNT,
    ("PostgreSQL", "28P01"): _PASSWORD, ("PostgreSQL", "28000"): _HOST, ("PostgreSQL", "3D000"): _NO_DATABASE,
}
SERVER = {
    ("SQL Server", "1205"): _LOCKS, ("SQL Server", "1222"): _LOCKS, ("SQL Server", "9002"): _SPACE,
    ("SQL Server", "1105"): _SPACE, ("SQL Server", "17809"): _CONNECTIONS, ("SQL Server", "10928"): _CONNECTIONS,
    ("SQL Server", "10929"): _CONNECTIONS, ("SQL Server", "6005"): _STARTING,
    ("MySQL", "1040"): _CONNECTIONS, ("MySQL", "1203"): _CONNECTIONS, ("MySQL", "1226"): _CONNECTIONS,
    ("MySQL", "1205"): _LOCKS, ("MySQL", "1213"): _LOCKS, ("MySQL", "1021"): _SPACE, ("MySQL", "1114"): _SPACE,
    ("MySQL", "1053"): _STARTING,
    ("PostgreSQL", "53300"): _CONNECTIONS, ("PostgreSQL", "40P01"): _LOCKS, ("PostgreSQL", "55P03"): _LOCKS,
    ("PostgreSQL", "53100"): _SPACE, ("PostgreSQL", "57P01"): _STARTING, ("PostgreSQL", "57P03"): _STARTING,
}


# What the login packet of the refused conversations says, when it is readable.
_METHOD = {
    "sql": (" El cliente entra con usuario y contraseña de SQL Server.",
            " The client logs in with a SQL Server user and password."),
    "windows": (" El cliente entra con autenticación de Windows (Kerberos o NTLM).",
                " The client logs in with Windows authentication (Kerberos or NTLM)."),
    "mixed": (" Unos intentos usan usuario y contraseña de SQL Server y otros autenticación de Windows.",
              " Some attempts use a SQL Server user and password and others Windows authentication."),
    None: (" La captura no muestra cómo intenta entrar el cliente (usuario de SQL Server o autenticación "
           "de Windows): el inicio de sesión va cifrado o no está en la captura.",
           " The capture does not show how the client tries to log in (SQL Server user or Windows "
           "authentication): the login is encrypted or not in the capture."),
}


def _login_method(state, streams: List[int]) -> Optional[str]:
    seen = {state.requests.sql_login_method[s] for s in streams if s in state.requests.sql_login_method}
    return "mixed" if len(seen) > 1 else seen.pop() if seen else None


def _evidence(server: str, engine: str, rows: list) -> dict:
    streams = sorted({s for _, _, refusal in rows for s in refusal.streams})
    clients = sorted({c for _, _, refusal in rows for c in refusal.clients})
    return {"server": server, "engine": engine, "errors": sum(r[0] for r in rows),
            "codes": [{"code": r[1], "count": r[0]} for r in rows[:5]], "clients": clients[:10],
            "stream_ids": streams[:10], "conversations": len(streams)}


def detect(state) -> List[Issue]:
    groups: Dict[Tuple[str, str], Dict[str, list]] = {}
    for (server, engine, code), refusal in state.requests.sql.items():
        kind = "login" if (engine, code) in LOGIN else "server" if (engine, code) in SERVER else "other"
        groups.setdefault((server, engine), {}).setdefault(kind, []).append((refusal.count, code, refusal))
    issues: List[Issue] = []
    for (server, engine), kinds in sorted(groups.items()):
        for rows in kinds.values():
            rows.sort(key=lambda r: (-r[0], r[1]))
        login, trouble, other = (kinds.get(k, []) for k in ("login", "server", "other"))
        if sum(r[0] for r in login) >= config.SQL_LOGIN_MIN:
            es, en, hint_es, hint_en = LOGIN[(engine, login[0][1])]
            evidence = _evidence(server, engine, login)
            how_es = how_en = ""
            if engine == "SQL Server":
                method = _login_method(state, evidence["stream_ids"])
                how_es, how_en = _METHOD[method]
                if method:
                    evidence["login_method"] = method
            issues.append(Issue(
                id="sql-login-%d" % len(issues), type="sql_login_failed", severity="warning",
                title="%s rechaza el inicio de sesión en %s" % (engine, server),
                detail="Rechazos: %d, desde %s. Error %s: %s.%s %s La red funciona: el rechazo lo "
                       "da la base de datos." % (evidence["errors"], ", ".join(evidence["clients"][:3]),
                                                 login[0][1], es, how_es, hint_es),
                title_en="%s refuses the login on %s" % (engine, server),
                detail_en="Refusals: %d, from %s. Error %s: %s.%s %s The network works: it is the "
                          "database that refuses." % (evidence["errors"], ", ".join(evidence["clients"][:3]),
                                                      login[0][1], en, how_en, hint_en),
                conversation=server, evidence=evidence))
        if trouble or sum(r[0] for r in other) >= config.SQL_OTHER_ERRORS_MIN:
            rows = trouble or other
            evidence = _evidence(server, engine, rows)
            code = rows[0][1]
            es, en, hint_es, hint_en = SERVER.get((engine, code)) or (
                "la consulta falla", "the query fails",
                "Busca el código en la documentación y en el log de la aplicación.",
                "Look the code up in the documentation and in the application log.")
            issues.append(Issue(
                id="sql-errors-%d" % len(issues), type="sql_errors",
                severity="warning" if trouble else "info",
                title="Errores de %s en %s" % (engine, server),
                detail="Respuestas de error: %d. La más repetida, %s: %s. %s" % (
                    evidence["errors"], code, es, hint_es),
                title_en="%s errors on %s" % (engine, server),
                detail_en="Error answers: %d. The most frequent, %s: %s. %s" % (
                    evidence["errors"], code, en, hint_en),
                conversation=server, evidence=evidence))
    return issues
