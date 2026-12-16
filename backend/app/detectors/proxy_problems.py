"""Explicit web proxy problems: authentication required (407), tunnels
(CONNECT) the proxy refuses, and proxy auto-configuration (PAC/WPAD) that
cannot be found.

Only what the HTTP request line and status show is used; the Proxy-Authorization
header is never read."""
from __future__ import annotations

from typing import Dict, List

from ..models import Issue


def _is_pac(uri: str) -> bool:
    path = uri.split("?", 1)[0].lower()
    return path.endswith("/wpad.dat") or path.endswith(".pac")


def _auth_issue(rows) -> Issue:
    proxies = sorted({r.server for r in rows})
    clients = sorted({r.client for r in rows})
    hosts = sorted({r.host for r in rows if r.host})
    return Issue(
        id="http-proxy-auth",
        type="http_proxy_auth",
        severity="warning",
        title="El proxy pide autenticación (407) a %d petición(es)" % len(rows),
        detail=("El proxy %s contesta 407 Proxy Authentication Required a %s. Si se repite "
                "y nunca pasa a 200, el equipo no consigue autenticarse: usuario sin "
                "permiso en el proxy, Kerberos/NTLM que falla (reloj, SPN) o una aplicación "
                "que no sabe autenticarse en un proxy. En FortiGate (proxy explícito) mira "
                "la política de autenticación; en Palo Alto, el perfil de autenticación del "
                "proxy explícito."
                % (", ".join(proxies[:3]), ", ".join(clients[:3]))),
        title_en="The proxy asks for authentication (407) on %d request(s)" % len(rows),
        detail_en=("Proxy %s answers 407 Proxy Authentication Required to %s. If it repeats "
                   "and never turns into 200, the machine cannot authenticate: user not "
                   "allowed on the proxy, Kerberos/NTLM failing (clock, SPN) or an "
                   "application that cannot authenticate to a proxy. On FortiGate (explicit "
                   "proxy) check the authentication policy; on Palo Alto, the explicit "
                   "proxy authentication profile."
                   % (", ".join(proxies[:3]), ", ".join(clients[:3]))),
        conversation=proxies[0],
        evidence={"proxies": proxies[:5], "clients": clients[:10], "requests": len(rows),
                  "hosts": hosts[:10]},
    )


def _connect_issue(rows) -> Issue:
    proxies = sorted({r.server for r in rows})
    targets = sorted({r.uri or r.host for r in rows if r.uri or r.host})
    statuses: Dict[str, int] = {}
    for row in rows:
        key = str(row.status) if row.status is not None else "sin respuesta"
        statuses[key] = statuses.get(key, 0) + 1
    codes = ", ".join("%s ×%d" % (k, v) for k, v in sorted(statuses.items()))
    codes_en = codes.replace("sin respuesta", "no answer")
    return Issue(
        id="http-proxy-connect",
        type="http_proxy_connect_failed",
        severity="warning",
        title="El proxy rechaza %d túnel(es) CONNECT" % len(rows),
        detail=("Las peticiones CONNECT a %s no se abren (%s). Con 403 el proxy lo prohíbe "
                "(categoría o destino bloqueado); con 502/503/504 el proxy no llega al "
                "destino; sin respuesta, el proxy no contesta. Las webs HTTPS y las "
                "aplicaciones que van por ese proxy fallan."
                % (", ".join(targets[:5]), codes)),
        title_en="The proxy refuses %d CONNECT tunnel(s)" % len(rows),
        detail_en=("CONNECT requests to %s do not open (%s). 403 means the proxy forbids it "
                   "(blocked category or destination); 502/503/504 means the proxy cannot "
                   "reach the destination; no answer means the proxy is silent. HTTPS sites "
                   "and applications that use that proxy fail."
                   % (", ".join(targets[:5]), codes_en)),
        conversation=proxies[0],
        evidence={"proxies": proxies[:5], "targets": targets[:10], "statuses": statuses,
                  "requests": len(rows)},
    )


def _pac_issue(rows) -> Issue:
    servers = sorted({r.server for r in rows})
    urls = sorted({"%s%s" % (r.host, r.uri.split("?", 1)[0]) for r in rows})
    return Issue(
        id="proxy-pac-missing",
        type="proxy_pac_missing",
        severity="warning",
        title="No se encuentra el archivo de configuración del proxy (PAC/WPAD)",
        detail=("Los equipos piden %s y no lo reciben (error o sin respuesta). Sin el PAC "
                "el navegador no sabe qué proxy usar: unas webs van directas y otras "
                "fallan, según lo que permita el firewall. Comprueba que el servidor web "
                "lo publica y que la GPO o el DHCP (opción 252) apuntan a la URL correcta."
                % ", ".join(urls[:3])),
        title_en="The proxy configuration file (PAC/WPAD) cannot be found",
        detail_en=("The machines ask for %s and do not get it (error or no answer). "
                   "Without the PAC the browser does not know which proxy to use: some "
                   "sites go direct and others fail, depending on what the firewall "
                   "allows. Check that the web server publishes it and that the GPO or "
                   "DHCP (option 252) points to the right URL." % ", ".join(urls[:3])),
        conversation=servers[0],
        evidence={"urls": urls[:5], "servers": servers[:5], "requests": len(rows)},
    )


def _wpad_dns_issue(names, clients) -> Issue:
    return Issue(
        id="wpad-not-found",
        type="wpad_not_found",
        severity="info",
        title="Los equipos buscan WPAD y no existe",
        detail=("Hay consultas DNS a %s sin respuesta o con NXDOMAIN. Windows y algunos "
                "navegadores buscan un proxy automático aunque no se use. Si no hay "
                "proxy, desactiva «Detectar la configuración automáticamente» por GPO: "
                "ahorra esperas al abrir el navegador y evita que alguien en la red "
                "publique un WPAD falso." % ", ".join(names[:3])),
        title_en="Machines look for WPAD and it does not exist",
        detail_en=("There are DNS queries for %s with no answer or NXDOMAIN. Windows and "
                   "some browsers look for an automatic proxy even when none is used. If "
                   "there is no proxy, turn off \"Automatically detect settings\" by GPO: it "
                   "saves waits when the browser opens and stops someone on the network "
                   "from publishing a fake WPAD." % ", ".join(names[:3])),
        evidence={"names": names[:5], "clients": clients[:10]},
    )


# A request with no answer only counts once the capture went on this long after it.
_UNANSWERED_WAIT_S = 5.0


def _failed(row, duration: float) -> bool:
    if row.status is None:
        return duration - row.time >= _UNANSWERED_WAIT_S
    return row.status >= 400


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    rows = state.http_requests
    duration = (state.last_ts - state.first_ts) if state.first_ts is not None and state.last_ts is not None else 0.0
    auth = [r for r in rows if r.status == 407]
    if auth:
        issues.append(_auth_issue(auth))
    connect = [r for r in rows if r.method.upper() == "CONNECT" and r.status != 407
               and _failed(r, duration)]
    if connect:
        issues.append(_connect_issue(connect))
    pac = [r for r in rows if r.method.upper() == "GET" and _is_pac(r.uri)
           and _failed(r, duration)]
    if pac:
        issues.append(_pac_issue(pac))

    names = set()
    clients = set()
    for error in state.dns_errors:
        if error.rcode == 3 and error.name.lower().split(".", 1)[0] == "wpad":
            names.add(error.name.lower())
            clients.add(error.client)
    for pending in state.dns_pending.values():
        for query in pending:
            if query.name.lower().split(".", 1)[0] == "wpad":
                names.add(query.name.lower())
                clients.add(query.client)
    if names:
        issues.append(_wpad_dns_issue(sorted(names), sorted(clients)))
    return issues
