"""Captive portal: HTTP requests for different sites are all redirected to the
same place, or to a firewall login page (FortiGate fgtauth, Palo Alto captive
portal on 6080-6082). The user has to log in (guest Wi-Fi, firewall user
authentication) before anything else works; HTTPS and apps simply time out.

Operating-system connectivity checks redirected anywhere are enough on their own.
Several sites sent to the same place count only when that place is internal (an
IP address, a private address or a local name): public sites legitimately send
users to a shared consent or login page."""
from __future__ import annotations

import ipaddress
from typing import Dict, List

from .. import config
from ..models import Issue

# Hosts that operating systems and browsers fetch over HTTP to detect a portal.
_CONNECTIVITY_CHECKS = {
    "connectivitycheck.gstatic.com", "clients3.google.com",
    "captive.apple.com", "www.msftconnecttest.com",
    "www.msftncsi.com", "detectportal.firefox.com", "nmcheck.gnome.org",
    "connectivity-check.ubuntu.com",
}


def _bare(host: str) -> str:
    return host.split(":", 1)[0].lower()


_LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".corp", ".home.arpa", ".localdomain")


def _internal(target: str, state) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    if "." not in target or target.endswith(_LOCAL_SUFFIXES):
        return True
    for address, name in state.resolved.items():
        if name.lower() == target:
            try:
                if ipaddress.ip_address(address).is_private:
                    return True
            except ValueError:
                continue
    return False


def detect(state) -> List[Issue]:
    redirects = state.services.redirects
    if not redirects:
        return []
    by_target: Dict[str, list] = {}
    for redirect in redirects:
        # A site redirecting to itself (http -> https, /a -> /b) is not a portal.
        if _bare(redirect.host) == redirect.target_host:
            continue
        by_target.setdefault(redirect.target_host, []).append(redirect)

    issues: List[Issue] = []
    for target, group in sorted(by_target.items()):
        hosts = sorted({_bare(r.host) for r in group if r.host})
        portal = next((r.portal for r in group if r.portal), None)
        checks = sorted(h for h in hosts if h in _CONNECTIVITY_CHECKS)
        if not (portal or checks or (len(hosts) >= config.CAPTIVE_MIN_HOSTS
                                     and _internal(target, state))):
            continue
        clients = sorted({r.client for r in group})
        who_es = ("una página de inicio de sesión de %s" % portal) if portal else target
        who_en = ("a %s login page" % portal) if portal else target
        issues.append(Issue(
            id="captive-portal-%d" % len(issues),
            type="captive_portal",
            severity="warning",
            title="Portal cautivo: las webs se redirigen a %s" % target,
            detail=("%d petición(es) HTTP a %s se redirigen a %s. Es un portal cautivo "
                    "(Wi-Fi de invitados o autenticación de usuarios en el firewall): hasta "
                    "que el usuario inicia sesión, HTTPS y las aplicaciones no funcionan y "
                    "solo se ven redirecciones. %s"
                    % (len(group), ", ".join(hosts[:4]) or "varios sitios", who_es,
                       "El sistema operativo ya lo detecta con sus comprobaciones de "
                       "conectividad (%s)." % ", ".join(checks[:2]) if checks else
                       "Si el equipo no debería pasar por el portal, revisa en qué política "
                       "o SSID cae (en FortiGate, la autenticación en la política o en la "
                       "interfaz; en Palo Alto, la política de Authentication o Captive "
                       "Portal).")),
            title_en="Captive portal: sites are redirected to %s" % target,
            detail_en=("%d HTTP request(s) to %s are redirected to %s. This is a captive "
                       "portal (guest Wi-Fi or firewall user authentication): until the "
                       "user logs in, HTTPS and applications do not work and only redirects "
                       "are seen. %s"
                       % (len(group), ", ".join(hosts[:4]) or "several sites", who_en,
                          "The operating system already detects it with its connectivity "
                          "checks (%s)." % ", ".join(checks[:2]) if checks else
                          "If the machine should not go through the portal, check which "
                          "policy or SSID it lands on (FortiGate: authentication on the "
                          "policy or interface; Palo Alto: the Authentication or Captive "
                          "Portal policy).")),
            conversation=group[0].server,
            evidence={
                "target": target,
                "portal": portal,
                "redirected_hosts": hosts[:10],
                "connectivity_checks": checks,
                "redirects": len(group),
                "clients": clients[:10],
            },
        ))
    return issues
