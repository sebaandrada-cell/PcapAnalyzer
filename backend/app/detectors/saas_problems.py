"""Microsoft 365, Teams and Zoom through the firewall: media ports blocked,
SSL inspection on their traffic, and traffic sent through an explicit proxy.

Microsoft (Optimize/Allow categories) and Zoom ask for direct, uninspected
access; inspection and proxies are the usual reason calls drop or Outlook keeps
asking for the password. Teams media relays live in 52.112.0.0/14 and
52.122.0.0/15 on UDP 3478-3481; Zoom uses UDP 8801-8810."""
from __future__ import annotations

import ipaddress
from typing import Dict, List, Optional

from .. import config
from ..models import Issue

_SERVICES = [
    ("Microsoft 365", ("teams.microsoft.com", "teams.cloud.microsoft", "cloud.microsoft",
                       "skype.com", "lync.com", "office.com", "office365.com", "office.net",
                       "outlook.com", "sharepoint.com", "microsoftonline.com",
                       "onmicrosoft.com")),
    ("Zoom", ("zoom.us", "zoom.com", "zoomgov.com")),
    ("Webex", ("webex.com", "wbx2.com")),
]
_TEAMS_MEDIA_NETS = [ipaddress.ip_network(n) for n in ("52.112.0.0/14", "52.122.0.0/15")]
_TEAMS_MEDIA_PORTS = range(3478, 3482)
_ZOOM_MEDIA_PORTS = range(8801, 8811)

# Words in a certificate issuer that give away an inspecting firewall or proxy.
_INSPECTORS = [
    ("fortinet", "FortiGate"), ("fortigate", "FortiGate"), ("palo alto", "Palo Alto"),
    ("zscaler", "Zscaler"), ("netskope", "Netskope"), ("sophos", "Sophos"),
    ("check point", "Check Point"), ("checkpoint", "Check Point"),
    ("forcepoint", "Forcepoint"), ("websense", "Forcepoint"), ("blue coat", "Blue Coat"),
    ("bluecoat", "Blue Coat"), ("cisco umbrella", "Cisco Umbrella"),
    ("barracuda", "Barracuda"), ("mcafee web gateway", "McAfee"), ("watchguard", "WatchGuard"),
    ("sonicwall", "SonicWall"), ("untangle", "Untangle"), ("smoothwall", "Smoothwall"),
    ("cato networks", "Cato Networks"), ("iboss", "iboss"),
]


def service_of(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    host = name.lower().rstrip(".").split(":", 1)[0]
    for service, suffixes in _SERVICES:
        if any(host == s or host.endswith("." + s) for s in suffixes):
            return service
    return None


def _teams_media_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in net for net in _TEAMS_MEDIA_NETS)


def _inspector(cert) -> Optional[str]:
    issuer = " ".join(x for x in (cert.issuer_cn, cert.issuer_o) if x).lower()
    for needle, vendor in _INSPECTORS:
        if needle in issuer:
            return vendor
    return None


def _media_issue(state, issues: List[Issue]) -> None:
    blocked: Dict[str, list] = {}
    for conv in state.udp_convs.values():
        if conv.bytes_rev or conv.packets < config.SAAS_MEDIA_MIN_UNANSWERED:
            continue
        service = None
        if conv.dst_port in _TEAMS_MEDIA_PORTS and (
                _teams_media_ip(conv.dst) or service_of(state.resolved.get(conv.dst))):
            service = "Teams"
        elif conv.dst_port in _ZOOM_MEDIA_PORTS:
            service = "Zoom"
        if service:
            blocked.setdefault(service, []).append(conv)
    for service, convs in sorted(blocked.items()):
        ports = sorted({c.dst_port for c in convs})
        servers = sorted({c.dst for c in convs})
        datagrams = sum(c.packets for c in convs)
        ports_text = ", ".join(str(p) for p in ports)
        issues.append(Issue(
            id="saas-media-%s" % service.lower(),
            type="saas_media_blocked",
            severity="warning",
            title="Audio y vídeo de %s bloqueados por UDP" % service,
            detail=("%d datagramas UDP de %s a %s (puertos %s) no reciben respuesta. Las "
                    "llamadas no fallan del todo, pero pasan a TCP 443: más retardo, cortes y "
                    "vídeo peor. Permite la salida UDP %s hacia los rangos del proveedor, "
                    "sin inspección y sin proxy."
                    % (datagrams, service, ", ".join(servers[:3]), ports_text,
                       "3478-3481" if service == "Teams" else "8801-8810")),
            title_en="%s audio and video blocked over UDP" % service,
            detail_en=("%d %s UDP datagrams to %s (ports %s) get no answer. Calls do not "
                       "fail outright, but fall back to TCP 443: more delay, drop-outs and "
                       "worse video. Allow outbound UDP %s to the provider's ranges, with no "
                       "inspection and no proxy."
                       % (datagrams, service, ", ".join(servers[:3]), ports_text,
                          "3478-3481" if service == "Teams" else "8801-8810")),
            conversation=servers[0],
            evidence={"service": service, "servers": servers[:10], "ports": ports,
                      "datagrams": datagrams,
                      "clients": sorted({c.src for c in convs})[:10]},
        ))


def _inspection_issue(state, issues: List[Issue]) -> None:
    found: Dict[tuple, set] = {}
    for session in state.tls_sessions.values():
        service = service_of(session.sni)
        cert = state.tls_certs.get(session.cert_fp) if session.cert_fp else None
        if not service or cert is None:
            continue
        vendor = _inspector(cert)
        if vendor:
            found.setdefault((service, vendor, cert.issuer_cn or cert.issuer_o or vendor),
                             set()).add(session.sni)
    for (service, vendor, issuer), names in sorted(found.items()):
        shown = ", ".join(sorted(names)[:4])
        issues.append(Issue(
            id="saas-inspection-%d" % len(issues),
            type="saas_ssl_inspection",
            severity="warning",
            title="%s pasa por inspección SSL (%s)" % (service, vendor),
            detail=("Las conexiones a %s llevan un certificado emitido por «%s»: el "
                    "firewall o el proxy descifra ese tráfico. %s pide excluirlo de la "
                    "inspección; con ella son habituales las llamadas que se cortan, "
                    "Outlook pidiendo la contraseña y fallos de sincronización. Añade esos "
                    "dominios a la exención de inspección (en FortiGate, «exempt» del perfil "
                    "SSL/SSH; en Palo Alto, una regla de Decryption con acción «no-decrypt»)."
                    % (shown, issuer, service)),
            title_en="%s goes through SSL inspection (%s)" % (service, vendor),
            detail_en=("Connections to %s carry a certificate issued by \"%s\": the firewall "
                       "or proxy decrypts that traffic. %s asks for it to be left out of "
                       "inspection; with it, dropped calls, Outlook asking for the password "
                       "and sync failures are common. Add those domains to the inspection "
                       "exemption (FortiGate: \"exempt\" in the SSL/SSH profile; Palo Alto: a "
                       "Decryption rule with action \"no-decrypt\")." % (shown, issuer, service)),
            evidence={"service": service, "inspector": vendor, "issuer": issuer,
                      "server_names": sorted(names)[:10]},
        ))


def _proxy_issue(state, issues: List[Issue]) -> None:
    by_service: Dict[str, list] = {}
    for row in state.http_requests:
        if row.method.upper() != "CONNECT":
            continue
        service = service_of(row.uri or row.host)
        if service:
            by_service.setdefault(service, []).append(row)
    for service, rows in sorted(by_service.items()):
        proxies = sorted({r.server for r in rows})
        targets = sorted({(r.uri or r.host).split(":", 1)[0] for r in rows})
        issues.append(Issue(
            id="saas-proxy-%s" % service.split()[0].lower(),
            type="saas_via_proxy",
            severity="info",
            title="%s sale por el proxy %s" % (service, proxies[0]),
            detail=("%d conexión(es) a %s van por el proxy explícito %s. %s recomienda "
                    "que su tráfico (sobre todo Teams y Exchange) salga directo: el proxy "
                    "añade retardo y suele romper la autenticación moderna. Exclúyelos en el "
                    "PAC o en la configuración del proxy."
                    % (len(rows), ", ".join(targets[:4]), ", ".join(proxies[:2]), service)),
            title_en="%s goes out through proxy %s" % (service, proxies[0]),
            detail_en=("%d connection(s) to %s go through explicit proxy %s. %s recommends "
                       "that its traffic (Teams and Exchange above all) goes out directly: "
                       "the proxy adds delay and often breaks modern authentication. Leave "
                       "them out in the PAC or the proxy settings."
                       % (len(rows), ", ".join(targets[:4]), ", ".join(proxies[:2]), service)),
            conversation=proxies[0],
            evidence={"service": service, "proxies": proxies[:5], "targets": targets[:10],
                      "connections": len(rows)},
        ))


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    _media_issue(state, issues)
    _inspection_issue(state, issues)
    _proxy_issue(state, issues)
    return issues
