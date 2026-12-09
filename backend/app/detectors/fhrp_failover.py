"""HSRP and VRRP: the active (master) gateway changed during the capture.

Each group's active/master router is followed over time. One change is a
failover or a preemption; many changes mean two routers that both think they
are active (split brain: the link between them, a VLAN missing on a trunk or
mismatched authentication) or a router that keeps restarting."""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue

_NAMES = {"hsrp": "HSRP", "hsrp2": "HSRPv2", "vrrp": "VRRP"}


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for (protocol, group), entry in sorted(state.stability.groups.items()):
        changes = max(0, len(entry.holders) - 1)
        if changes == 0 and entry.coups == 0 and entry.resigns == 0:
            continue
        name = _NAMES.get(protocol, protocol.upper())
        flapping = changes >= config.FHRP_FLAP_MIN_CHANGES
        order = []
        for holder in entry.holders:
            if not order or order[-1] != holder[0]:
                order.append(holder[0])
        sequence = " → ".join(order[:8]) + (" …" if len(order) > 8 else "")
        vip = (" (IP virtual %s)" % entry.virtual_ip) if entry.virtual_ip else ""
        vip_en = (" (virtual IP %s)" % entry.virtual_ip) if entry.virtual_ip else ""
        extra = []
        extra_en = []
        if entry.coups:
            extra.append("%d mensaje(s) coup" % entry.coups)
            extra_en.append("%d coup message(s)" % entry.coups)
        if entry.resigns:
            extra.append("%d renuncia(s) del activo" % entry.resigns)
            extra_en.append("%d resign(s) by the active router" % entry.resigns)
        extras = (" Además: %s." % ", ".join(extra)) if extra else ""
        extras_en = (" Also: %s." % ", ".join(extra_en)) if extra_en else ""
        if flapping:
            hint = ("Con tantos cambios lo habitual es que los dos routers se crean activos a "
                    "la vez: revisa el enlace o la VLAN entre ellos, que el grupo y la "
                    "autenticación coincidan, y si uno se reinicia.")
            hint_en = ("So many changes usually mean both routers believe they are active: "
                       "check the link or VLAN between them, that group and authentication "
                       "match, and whether one keeps restarting.")
        else:
            hint = ("Un cambio aislado es una conmutación por error o una preferencia "
                    "(preempt): mira en el router qué interfaz o seguimiento (track) cayó.")
            hint_en = ("A single change is a failover or a preemption: check on the router "
                       "which interface or tracked object went down.")
        issues.append(Issue(
            id="fhrp-%s-%s" % (protocol, group),
            type="fhrp_active_change",
            severity="warning" if flapping else "info",
            title="%s grupo %s: el router activo cambió %d vez/veces" % (name, group, changes),
            detail="Router activo en orden: %s%s.%s %s" % (sequence or "?", vip, extras, hint),
            title_en="%s group %s: the active router changed %d time(s)" % (name, group, changes),
            detail_en="Active router in order: %s%s.%s %s" % (sequence or "?", vip_en, extras_en, hint_en),
            evidence={
                "protocol": protocol, "group": group, "virtual_ip": entry.virtual_ip,
                "changes": changes, "active_sequence": order[:20],
                "coups": entry.coups, "resigns": entry.resigns,
            },
        ))
    return issues
