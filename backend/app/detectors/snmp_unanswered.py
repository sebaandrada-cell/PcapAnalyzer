"""SNMP polls nobody answers.

An SNMP v1/v2c agent stays silent when the community is wrong, so silence from
a host that is clearly up points at the community or the agent's access list.
"""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue


def detect(state) -> List[Issue]:
    silent: Dict[tuple, dict] = {}
    for (manager, agent), pair in sorted(state.requests.snmp.items()):
        if pair.replies or pair.requests < config.SNMP_MIN_UNANSWERED:
            continue
        alive = state.talkers.get(agent, {}).get("bytes_sent", 0) > 0
        group = silent.setdefault((manager, alive), {"servers": [], "requests": 0})
        group["servers"].append(agent)
        group["requests"] += pair.requests
    issues: List[Issue] = []
    for (manager, alive), group in sorted(silent.items()):
        servers = group["servers"]
        one = len(servers) == 1
        issues.append(Issue(
            id="snmp-unanswered-%d" % len(issues),
            type="snmp_unanswered",
            severity="warning",
            title="Sin respuesta a SNMP: %s" % (servers[0] if one else "%d equipos" % len(servers)),
            detail=("%s hizo %d consultas SNMP (UDP 161) a %s y no volvió ninguna respuesta. %s"
                    % (manager, group["requests"], ", ".join(servers[:5]),
                       "El equipo está encendido, porque hay otro tráfico suyo en la captura. Con SNMP "
                       "v1 o v2c, un equipo que recibe una comunidad equivocada se calla: revisa la "
                       "comunidad y la lista de IP a las que deja preguntar." if alive else
                       "No hay ningún paquete suyo en la captura. Puede ser la comunidad (un equipo con "
                       "SNMP v1 o v2c no contesta si es incorrecta), su lista de acceso, un firewall "
                       "que corta UDP 161 o que esté apagado. Un ping los distingue.")),
            title_en="No answer to SNMP: %s" % (servers[0] if one else "%d devices" % len(servers)),
            detail_en=("%s sent %d SNMP queries (UDP 161) to %s and no answer came back. %s"
                       % (manager, group["requests"], ", ".join(servers[:5]),
                          "The device is up, as the capture has other traffic from it. With SNMP v1 or "
                          "v2c a device that gets the wrong community stays silent: check the community "
                          "and the list of addresses allowed to ask." if alive else
                          "There is no packet from it in the capture. It may be the community (an SNMP "
                          "v1 or v2c device does not answer a wrong one), its access list, a firewall "
                          "blocking UDP 161, or the device may be off. A ping tells them apart.")),
            conversation="%s <-> %s" % (manager, servers[0]) if one else None,
            evidence={"client": manager, "servers": servers[:5], "targets": len(servers),
                      "requests": group["requests"], "seen_alive": alive},
        ))
    return issues
