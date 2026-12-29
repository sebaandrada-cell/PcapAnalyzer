"""Demo mode (LLM_DEMO=1): deterministic fake AI responses built from the
analysis itself — no API calls, no credentials, no cost. Lets users exercise
the diagnosis panel and the NL query bar before configuring a real key.
"""
from __future__ import annotations

import unicodedata
from typing import Any, Dict, List, Tuple

from ..models import AnalysisResult, Issue

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

_NEXT_STEP_BY_TYPE = {
    "stp_topology_change": "Busca en el switch de dónde vino el último cambio de topología "
                           "(show spanning-tree detail) y activa PortFast o edge en los "
                           "puertos de acceso.",
    "fhrp_active_change": "Revisa en los dos routers el estado del grupo (show standby o show "
                          "vrrp), el enlace entre ellos y qué seguimiento hizo cambiar al activo.",
    "ospf_topology_change": "Mira el log del router por cambios de vecino OSPF y compara el MTU "
                            "y los temporizadores hello/dead en los dos extremos.",
    "routing_loop": "Haz un traceroute al destino y revisa las rutas estáticas o por defecto "
                    "de los saltos que se repiten.",
    "tcp_syn_rst": "Revisa las reglas del firewall entre los hosts implicados y "
                   "confirma que el puerto de destino está en escucha.",
    "tcp_retransmissions": "Comprueba pérdida de paquetes en el camino (errores de "
                           "interfaz, duplex, saturación de enlaces) entre los extremos.",
    "ip_duplicate": "Localiza las dos MACs que anuncian la misma IP y corrige la "
                    "dirección duplicada (o investiga un posible ARP spoofing).",
    "port_scan": "Identifica el equipo que escanea y confirma si es una herramienta "
                 "autorizada; si no lo es, aíslalo y revísalo.",
    "cleartext_credentials": "Cambia el servicio a su versión cifrada y cambia las "
                             "contraseñas que han viajado en claro.",
    "disguised_executable_download": "Pasa el antivirus al equipo que lo descargó, "
                                     "bloquea el servidor y busca el archivo en el disco.",
    "insecure_protocol": "Sustituye el protocolo por su versión segura (SSH, SMB 2/3, "
                         "SNMPv3) y desactiva el antiguo en los servidores.",
    "arp_spoofing": "Localiza el puerto del switch de esa MAC, aíslalo y activa "
                    "Dynamic ARP Inspection en la VLAN.",
    "ip_fragment_overlap": "Bloquea los fragmentos solapados en el cortafuegos e "
                           "identifica el equipo que los envía.",
    "arp_storm": "Identifica el equipo que más pregunta: si barre muchas direcciones, "
                 "busca el escaneo que lo provoca; si repite pocas, revisa su "
                 "configuración y descarta un bucle de capa 2 (STP).",
    "ike_no_response": "Verifica que el gateway VPN está activo y que UDP 500/4500 "
                       "no está bloqueado en el camino.",
    "tunnel_one_way": "Comprueba que el otro extremo del túnel está vivo, que sus "
                      "claves o SAs siguen vigentes y que la vuelta no sale por otra ruta.",
    "tunnel_handshake_no_response": "Confirma que el puerto UDP del túnel llega al peer "
                                    "y que este tiene configurada la clave del cliente.",
    "tunnel_renegotiation": "Busca pérdida intermitente o un NAT que caduque la sesión, "
                            "y revisa los tiempos de vida, DPD y keepalive en ambos extremos.",
    "esp_one_way": "Revisa el estado de las SAs IPsec en ambos extremos y el routing "
                   "de retorno del túnel.",
    "ip_fragments_incomplete": "Busca filtros que descarten fragmentos IP y revisa el "
                               "MTU de los enlaces intermedios.",
    "pmtud_blackhole": "Permite ICMP tipo 3/código 4 en los firewalls del camino o "
                       "ajusta el MSS clamping en el router.",
    "ipsec_outer_fragmentation": "Baja el MTU de la interfaz del túnel o ajusta el MSS "
                                 "clamping en el gateway para que el paquete cifrado "
                                 "quepa sin fragmentar.",
    "dns_unanswered": "Comprueba la disponibilidad del servidor DNS y que UDP 53 no "
                      "esté filtrado.",
    "dns_slow": "Mide la latencia hacia el servidor DNS y valora usar un resolver "
                "más cercano.",
    "dns_servfail": "Revisa los logs del servidor DNS: zona rota, upstream caído o "
                    "validación DNSSEC fallida.",
    "tls_handshake_failure": "Compara versiones de TLS y cipher suites soportadas "
                             "por cliente y servidor.",
    "tcp_zero_window": "Revisa la carga de la aplicación receptora: no vacía su "
                       "buffer a tiempo.",
    "tcp_slow_handshake": "Mide el RTT hacia el servidor y su carga: el SYN-ACK "
                          "tarda demasiado.",
    "tcp_idle_cut": "Compara el silencio del aviso con el tiempo de inactividad de sesiones "
                    "del firewall y activa el keepalive por debajo de ese límite.",
    "tcp_no_window_scaling": "Activa window scaling en el extremo que no lo ofrece y comprueba "
                             "que ningún equipo intermedio reescribe las opciones TCP.",
    "tcp_delayed_ack_stalls": "Pide al responsable de la aplicación que envíe cada petición de "
                              "una vez o active TCP_NODELAY.",
    "tcp_slow_response": "Revisa la carga y los logs del servidor a la hora de las respuestas "
                         "lentas; la espera no la pone la red.",
    "ping_loss": "Haz ping a cada salto del camino, empezando por la puerta de enlace, para ver en cuál empieza la pérdida.",
    "ping_unanswered": "Comprueba si el destino contesta a otro servicio: si contesta, solo bloquea el ping.",
    "snmp_unanswered": "Compara la comunidad o el usuario SNMP del monitor con los del equipo y revisa su lista de acceso.",
    "dhcpv6_no_response": "Revisa el servidor o el relay DHCPv6 de esa VLAN, o desactiva IPv6 si no se usa.",
    "bgp_session_down": "Cruza la hora del corte con el log de los dos routers BGP y revisa el enlace entre ellos.",
    "smtp_rejected": "Busca el código de rechazo en el log del servidor de correo y corrige la cuenta, el relay o el destinatario.",
    "sql_login_failed": "Revisa la cuenta y la base de datos en la cadena de conexión de la aplicación.",
    "sql_errors": "Busca los códigos de error en el log de la base de datos a esa hora.",
    "broadcast_storm": "Localiza en los switches el puerto con más broadcast y comprueba si hay un bucle.",
    "microburst_loss": "Mira los descartes de salida en los puertos del camino durante las ráfagas.",
    "periodic_outage": "Cruza las horas de los cortes con los logs del switch, el punto de "
                       "acceso y el firewall.",
    "http_server_errors": "Revisa los logs de la aplicación y de sus dependencias "
                          "(backend, base de datos, proxy inverso) en el momento de "
                          "los errores 5xx.",
    "http_client_errors": "Identifica qué cliente y qué rutas generan los 4xx: URL "
                          "obsoletas, credenciales o un límite de peticiones.",
    "http_slow": "Compara el tiempo de respuesta HTTP con el RTT del saludo TCP: si la "
                 "red es rápida, perfila la aplicación o su base de datos.",
    "dhcp_nak": "Comprueba que solo hay un servidor DHCP por segmento y que el ámbito "
                "coincide con la subred del cliente.",
    "dhcp_declined": "Busca el equipo con IP fija dentro del rango DHCP y exclúyela "
                     "del ámbito o cambia su dirección.",
    "dhcp_no_response": "Verifica que el servidor DHCP está activo y con direcciones "
                        "libres, y que la VLAN tiene configurado el relay (ip helper).",
    "tcp_syn_unanswered": "Busca en los logs del firewall una regla que descarte ese "
                          "puerto sin avisar y confirma que el destino está encendido.",
    "tcp_synack_rst": "Revisa el timeout de conexión de la aplicación cliente y si hay "
                      "NAT o rutas asimétricas entre los dos extremos.",
    "dhcp_rogue_server": "Confirma cuál es el servidor DHCP legítimo y localiza el "
                         "otro por su MAC; activa DHCP snooping en el switch.",
    "ipv6_rogue_ra": "Identifica qué routers deben anunciar IPv6 en ese segmento y "
                     "activa RA Guard en los puertos de acceso.",
    "windows_logon_failure": "Busca los eventos 4625 y 4771 en el controlador de dominio "
                             "para ver qué cuenta falla y desde qué equipo.",
    "windows_auth_misconfig": "Corrige la configuración que indica el aviso (hora, SPN, "
                              "tipos de cifrado o firma LDAP) y repite la prueba.",
    "sip_call_failures": "Mira el código SIP del aviso en el registro de llamadas de la centralita "
                         "o del proveedor y prueba una llamada al mismo destino.",
    "sip_no_response": "Comprueba que el firewall deja pasar el SIP hacia esa IP y puerto y "
                       "desactiva el SIP ALG del router.",
    "sip_register_failure": "Revisa usuario, contraseña y dominio SIP del teléfono contra los "
                            "de la centralita o el proveedor.",
    "rtp_one_way": "Desactiva el SIP ALG del router y revisa el NAT y la IP externa que anuncia "
                   "la centralita en el SDP.",
    "rtp_quality": "Captura cerca de quien recibe el audio para localizar el tramo con pérdidas "
                   "y revisa la QoS (DSCP EF) del enlace.",
    "wifi_retries": "Mira la ocupación del canal y las redes vecinas en el mismo canal, y "
                    "cambia de canal o baja la potencia de los AP que se pisan.",
    "wifi_weak_signal": "Repite la captura junto al equipo afectado; si la señal sigue baja, "
                        "acerca el punto de acceso o añade otro.",
    "wifi_disconnects": "Busca en el controlador o el AP el evento de esa MAC con el mismo "
                        "motivo; con 15 o 23 revisa la clave WPA o el RADIUS.",
    "wifi_join_refused": "Revisa en el AP el límite de clientes, las velocidades básicas y el "
                         "tipo de seguridad que exige.",
    "wifi_deauth_flood": "Localiza el emisor con el WIPS o el controlador y activa PMF (802.11w) "
                         "obligatorio o WPA3.",
    "wifi_handshake_failure": "Vuelve a escribir la contraseña Wi-Fi en ese equipo y compárala "
                              "con la del SSID en el AP; con 802.1X, mira el log del RADIUS.",
    "wifi_slow_roaming": "Activa 802.11r (FT) u OKC en el SSID y comprueba que el cliente lo "
                         "admita.",
    "wifi_low_data_rate": "Sube la velocidad mínima del SSID (quita 1-11 Mbit/s) y revisa la "
                          "señal de ese equipo.",
    "wifi_channel_busy": "Reparte los AP en canales que no se pisen, baja la potencia o pasa los "
                         "clientes a 5 GHz.",
    "tls_legacy_version": "Habilita TLS 1.2 o 1.3 en el servidor y desactiva SSL 3.0, "
                          "TLS 1.0 y TLS 1.1.",
    "tls_suspicious_certificate": "Comprueba en el propio servidor qué certificado tiene "
                                  "instalado y quién lo emitió; si no lo reconoces, aísla el "
                                  "equipo que se conecta a él y revisa qué proceso abre esa "
                                  "conexión.",
    "radius_access_reject": "Busca en el log del servidor RADIUS (NPS, ClearPass, ISE, "
                            "FreeRADIUS) el motivo de cada rechazo a esa hora: la captura no lo "
                            "lleva.",
    "radius_no_response": "Comprueba que el servidor está activo, que el NAS está dado de alta "
                          "como cliente con el mismo secreto compartido y que UDP 1812/1813 "
                          "pasa por el firewall.",
    "radius_slow": "Mide cuánto tarda el servidor RADIUS en consultar su directorio (AD/LDAP) "
                   "y ajusta el timeout del NAS por encima de esa latencia.",
    "radius_coa_nak": "Comprueba que el NAS tiene CoA habilitado para ese servidor y que la "
                      "sesión sigue activa cuando llega el CoA.",
    "eap_method_rejected": "Alinea el método EAP del perfil del cliente con el que permite la "
                           "política del servidor RADIUS.",
    "eap_failure": "Revisa el log del servidor RADIUS para el equipo afectado y confirma que "
                   "el cliente confía en el certificado del servidor.",
    "eapol_supplicant_silent": "Si el equipo debe usar 802.1X, activa su suplicante; si no, "
                               "confirma que tiene MAB o una VLAN de invitados.",
    "eapol_start_unanswered": "Revisa la configuración 802.1X del puerto del switch o del SSID "
                              "en el punto de acceso.",
}

# English counterpart of _NEXT_STEP_BY_TYPE. Keep both dicts in sync: a missing
# key silently drops that issue's step from the English text (tests enforce it).
_NEXT_STEP_BY_TYPE_EN = {
    "stp_topology_change": "Find on the switch where the last topology change came from "
                           "(show spanning-tree detail) and enable PortFast or edge on access "
                           "ports.",
    "fhrp_active_change": "Check the group state on both routers (show standby or show vrrp), "
                          "the link between them and which tracked object moved the active role.",
    "ospf_topology_change": "Check the router log for OSPF neighbour changes and compare MTU and "
                            "hello/dead timers on both ends.",
    "routing_loop": "Traceroute to the destination and check the static or default routes of "
                    "the hops that repeat.",
    "tcp_syn_rst": "Check the firewall rules between the hosts involved and "
                   "confirm the destination port is listening.",
    "tcp_retransmissions": "Check for packet loss along the path (interface errors, "
                           "duplex, saturated links) between the endpoints.",
    "ip_duplicate": "Find the two MACs announcing the same IP and fix the duplicate "
                    "address (or investigate possible ARP spoofing).",
    "port_scan": "Identify the scanning host and confirm whether it is an authorised "
                 "tool; if not, isolate and inspect it.",
    "cleartext_credentials": "Move the service to its encrypted version and change the "
                             "passwords that travelled in clear.",
    "disguised_executable_download": "Scan the host that downloaded it with the "
                                     "antivirus, block the server and find the file on disk.",
    "insecure_protocol": "Replace the protocol with its secure version (SSH, SMB 2/3, "
                         "SNMPv3) and disable the old one on the servers.",
    "arp_spoofing": "Find the switch port of that MAC, isolate it and enable Dynamic "
                    "ARP Inspection on the VLAN.",
    "ip_fragment_overlap": "Block overlapping fragments at the firewall and identify the "
                           "host sending them.",
    "arp_storm": "Identify the device asking the most: if it sweeps many addresses, "
                 "find the scan behind it; if it repeats a few, check its "
                 "configuration and rule out a layer-2 loop (STP).",
    "ike_no_response": "Verify that the VPN gateway is up and that UDP 500/4500 is "
                       "not blocked along the path.",
    "tunnel_one_way": "Check that the far end of the tunnel is alive, its keys or SAs "
                      "are still valid and the return path does not take another route.",
    "tunnel_handshake_no_response": "Confirm the tunnel's UDP port reaches the peer and "
                                    "that the peer has the client's key configured.",
    "tunnel_renegotiation": "Look for intermittent loss or a NAT expiring the session, and "
                            "check lifetimes, DPD and keepalives at both ends.",
    "esp_one_way": "Check the state of the IPsec SAs at both ends and the return "
                   "routing of the tunnel.",
    "ip_fragments_incomplete": "Look for filters that drop IP fragments and review "
                               "the MTU of the intermediate links.",
    "pmtud_blackhole": "Allow ICMP type 3/code 4 on the firewalls along the path or "
                       "adjust MSS clamping on the router.",
    "ipsec_outer_fragmentation": "Lower the MTU of the tunnel interface or clamp the TCP "
                                 "MSS on the gateway so the encrypted packet fits without "
                                 "fragmenting.",
    "dns_unanswered": "Check the availability of the DNS server and that UDP 53 is "
                      "not filtered.",
    "dns_slow": "Measure the latency to the DNS server and consider using a closer "
                "resolver.",
    "dns_servfail": "Review the DNS server logs: broken zone, upstream down or failed "
                    "DNSSEC validation.",
    "tls_handshake_failure": "Compare the TLS versions and cipher suites supported by "
                             "client and server.",
    "tcp_zero_window": "Check the load on the receiving application: it is not "
                       "draining its buffer in time.",
    "tcp_slow_handshake": "Measure the RTT to the server and its load: the SYN-ACK "
                          "takes too long.",
    "tcp_idle_cut": "Compare the silence in the finding with the firewall's session idle "
                    "timeout and enable keepalives below that limit.",
    "tcp_no_window_scaling": "Enable window scaling on the end that does not offer it and check "
                             "that no device in between rewrites the TCP options.",
    "tcp_delayed_ack_stalls": "Ask the application owner to send each request in one write or "
                              "to set TCP_NODELAY.",
    "tcp_slow_response": "Check the server load and logs at the time of the slow answers; the "
                         "wait does not come from the network.",
    "ping_loss": "Ping every hop of the path, starting with the default gateway, to see where the loss begins.",
    "ping_unanswered": "Check whether the target answers another service: if it does, it only blocks pings.",
    "snmp_unanswered": "Compare the SNMP community or user on the monitor with the device's and check its access list.",
    "dhcpv6_no_response": "Check the DHCPv6 server or relay of that VLAN, or turn IPv6 off if it is not used.",
    "bgp_session_down": "Match the time of the drop against the log of both BGP routers and check the link between them.",
    "smtp_rejected": "Look the refusal code up in the mail server log and fix the account, the relay or the recipient.",
    "sql_login_failed": "Check the account and the database in the application's connection string.",
    "sql_errors": "Look the error codes up in the database log at that time.",
    "broadcast_storm": "Find the switch port with the most broadcast and check for a loop.",
    "microburst_loss": "Check the output drops on the ports of the path during the bursts.",
    "periodic_outage": "Match the times of the cuts against the switch, access point and "
                       "firewall logs.",
    "http_server_errors": "Check the application logs and its dependencies (backend, "
                          "database, reverse proxy) at the time of the 5xx errors.",
    "http_client_errors": "Identify which client and paths produce the 4xx: stale "
                          "URLs, credentials or a rate limit.",
    "http_slow": "Compare the HTTP response time with the TCP handshake RTT: if the "
                 "network is fast, profile the application or its database.",
    "dhcp_nak": "Make sure there is a single DHCP server per segment and its scope "
                "matches the client's subnet.",
    "dhcp_declined": "Find the host with a static IP inside the DHCP range and exclude "
                     "it from the scope or change its address.",
    "dhcp_no_response": "Verify the DHCP server is up with free addresses and that the "
                        "VLAN has the relay (ip helper) configured.",
    "tcp_syn_unanswered": "Search the firewall logs for a rule that silently drops that "
                          "port and confirm the destination is powered on.",
    "tcp_synack_rst": "Check the client application's connect timeout and look for NAT "
                      "or asymmetric routing between the two ends.",
    "dhcp_rogue_server": "Confirm which DHCP server is the legitimate one, find the other "
                         "by its MAC and enable DHCP snooping on the switch.",
    "ipv6_rogue_ra": "Work out which routers should announce IPv6 on that segment and "
                     "enable RA Guard on the access ports.",
    "windows_logon_failure": "Look up events 4625 and 4771 on the domain controller to "
                             "see which account fails and from which computer.",
    "windows_auth_misconfig": "Fix the setting the finding points to (time, SPN, encryption "
                              "types or LDAP signing) and test again.",
    "sip_call_failures": "Look up the SIP code from the finding in the call log of the PBX or "
                         "the provider and place a test call to the same destination.",
    "sip_no_response": "Check that the firewall lets SIP through to that IP and port and turn "
                       "off the router's SIP ALG.",
    "sip_register_failure": "Check the phone's SIP user, password and domain against the PBX "
                            "or provider settings.",
    "rtp_one_way": "Turn off the router's SIP ALG and check the NAT and the external IP the "
                   "PBX announces in the SDP.",
    "rtp_quality": "Capture close to the side receiving the audio to find the lossy stretch and "
                   "check QoS (DSCP EF) on the link.",
    "wifi_retries": "Check channel use and neighbouring networks on the same channel, then "
                    "change channel or lower the power of overlapping APs.",
    "wifi_weak_signal": "Capture again next to the affected device; if the signal stays low, "
                        "move the access point closer or add one.",
    "wifi_disconnects": "Look up that MAC's event with the same reason on the controller or AP; "
                        "with 15 or 23 check the WPA key or RADIUS.",
    "wifi_join_refused": "Check the AP's client limit, basic rates and required security type.",
    "wifi_deauth_flood": "Locate the sender with the WIPS or controller and make PMF (802.11w) "
                         "mandatory or use WPA3.",
    "wifi_handshake_failure": "Retype the Wi-Fi passphrase on that device and compare it with the "
                              "SSID's on the AP; with 802.1X, check the RADIUS log.",
    "wifi_slow_roaming": "Enable 802.11r (FT) or OKC on the SSID and check the client supports it.",
    "wifi_low_data_rate": "Raise the SSID's minimum rate (drop 1-11 Mbit/s) and check that "
                          "device's signal.",
    "wifi_channel_busy": "Spread the APs over non-overlapping channels, lower their power or move "
                         "clients to 5 GHz.",
    "tls_legacy_version": "Enable TLS 1.2 or 1.3 on the server and disable SSL 3.0, "
                          "TLS 1.0 and TLS 1.1.",
    "tls_suspicious_certificate": "Check on the server itself which certificate is "
                                  "installed and who issued it; if you do not recognise it, "
                                  "isolate the host connecting to it and find which process "
                                  "opens that connection.",
    "radius_access_reject": "Look up the reason for each reject in the RADIUS server log "
                            "(NPS, ClearPass, ISE, FreeRADIUS) at that time: the capture does "
                            "not carry it.",
    "radius_no_response": "Check that the server is up, that the NAS is registered as a client "
                          "with the same shared secret and that UDP 1812/1813 passes the "
                          "firewall.",
    "radius_slow": "Measure how long the RADIUS server takes to query its directory (AD/LDAP) "
                   "and set the NAS timeout above that latency.",
    "radius_coa_nak": "Check that CoA is enabled on the NAS for that server and that the "
                      "session is still active when the CoA arrives.",
    "eap_method_rejected": "Align the EAP method in the client profile with the one the RADIUS "
                           "server policy allows.",
    "eap_failure": "Check the RADIUS server log for the affected device and confirm the client "
                   "trusts the server certificate.",
    "eapol_supplicant_silent": "If the device should use 802.1X, enable its supplicant; if not, "
                               "confirm it has MAB or a guest VLAN.",
    "eapol_start_unanswered": "Check the 802.1X configuration of the switch port or of the SSID "
                              "on the access point.",
}

DEMO_MARK = "_(modo demo: texto generado sin IA — configura ANTHROPIC_API_KEY para el diagnóstico real)_"

# Language-specific scaffolding. The interpolated evidence (issue titles and
# details) comes from the detectors, which provide Spanish text plus English
# title_en/detail_en; demo mode is a fallback for trying the UI without an API
# key.
_DEMO = {
    "es": {
        "h": ("Qué está pasando", "Causa probable", "Siguiente paso recomendado"),
        "mark": DEMO_MARK,
        "fallback_step": "Revisa en detalle los problemas listados en el dashboard.",
        "intro": "La captura (%d paquetes, %d conversaciones) presenta %d problema(s); "
                 "los más relevantes: %s",
        "clean_story": "La captura (%d paquetes, %d conversaciones) no presenta "
                       "problemas detectables por el motor.",
        "clean_cause": "Tráfico dentro de parámetros normales.",
        "clean_step": "Si el problema persiste, captura en otro punto de la red o "
                      "durante más tiempo.",
        "suffix": "(modo demo)",
    },
    "en": {
        "h": ("What is happening", "Likely cause", "Recommended next step"),
        "mark": "_(demo mode: text generated without AI — set ANTHROPIC_API_KEY for "
                "the real diagnosis)_",
        "fallback_step": "Review the problems listed in the dashboard in detail.",
        "intro": "The capture (%d packets, %d conversations) has %d problem(s); "
                 "the most relevant: %s",
        "clean_story": "The capture (%d packets, %d conversations) has no problems "
                       "detectable by the engine.",
        "clean_cause": "Traffic within normal parameters.",
        "clean_step": "If the problem persists, capture at another point in the "
                      "network or for longer.",
        "suffix": "(demo mode)",
    },
}


def _demo(lang: str):
    return _DEMO.get(lang, _DEMO["es"])


def _top_issues(analysis: AnalysisResult, count: int = 3) -> List[Issue]:
    return sorted(
        analysis.issues, key=lambda i: _SEVERITY_ORDER.get(i.severity, 9)
    )[:count]


def demo_diagnosis(analysis: AnalysisResult, lang: str = "es") -> Dict[str, Any]:
    cfg = _demo(lang)
    h1, h2, h3 = cfg["h"]
    issues = _top_issues(analysis)
    summary = analysis.summary

    if issues:
        english = lang == "en"
        story = " ".join(
            (issue.detail_en if english and issue.detail_en else issue.detail)
            for issue in issues[:2]
        )
        causes = "; ".join(
            (issue.title_en if english and issue.title_en else issue.title)
            for issue in issues
        )
        next_steps = _NEXT_STEP_BY_TYPE_EN if english else _NEXT_STEP_BY_TYPE
        steps = []
        for issue in issues:
            step = next_steps.get(issue.type)
            if step and step not in steps:
                steps.append(step)
        if not steps:
            steps.append(cfg["fallback_step"])
        steps_text = " ".join(
            "%d) %s" % (index + 1, step) for index, step in enumerate(steps[:3])
        )
        text = (
            "**%s**: %s\n\n**%s**: %s.\n\n**%s**: %s\n\n%s"
            % (h1,
               cfg["intro"] % (summary.packets, summary.conversations,
                               len(analysis.issues), story),
               h2, causes, h3, steps_text, cfg["mark"])
        )
    else:
        text = (
            "**%s**: %s\n\n**%s**: %s\n\n**%s**: %s\n\n%s"
            % (h1, cfg["clean_story"] % (summary.packets, summary.conversations),
               h2, cfg["clean_cause"], h3, cfg["clean_step"], cfg["mark"])
        )

    return {
        "diagnosis": text,
        "model": "demo",
        "usage": {"input_tokens": 0, "output_tokens": 0},
    }


# keyword sets -> (display filter, explanation, matching issue types)
_QUERY_RULES: List[Tuple[Tuple[str, ...], str, str, Tuple[str, ...]]] = [
    (("retransmis", "perdida", "congestion"),
     "tcp.analysis.retransmission",
     "Paquetes TCP retransmitidos",
     ("tcp_retransmissions", "pmtud_blackhole")),
    (("dns",),
     "dns",
     "Todo el tráfico DNS",
     ("dns_unanswered", "dns_slow", "dns_servfail", "dns_nxdomain")),
    (("rst", "firewall", "rechaz", "bloque", "fallid"),
     "tcp.flags.reset == 1",
     "Paquetes TCP con el flag RST",
     ("tcp_syn_rst",)),
    (("vpn", "esp", "ike", "tunel", "ipsec", "wireguard", "openvpn", "gre", "l2tp", "teredo"),
     "esp || isakmp || wg || openvpn || gre || l2tp || teredo",
     "Tráfico de túneles (IPsec, WireGuard, OpenVPN, GRE, L2TP, Teredo)",
     ("ike_no_response", "ike_handshake_incomplete", "esp_one_way", "tunnel_one_way",
      "tunnel_handshake_no_response", "tunnel_renegotiation")),
    (("tls", "ssl", "certific", "handshake"),
     "tls",
     "Tráfico TLS",
     ("tls_handshake_failure", "tls_alert", "tcp_slow_handshake")),
    (("fragment", "mtu", "mss"),
     "ip.flags.mf == 1 || ip.frag_offset > 0 || icmp.type == 3",
     "Fragmentos IP y avisos de MTU",
     ("ip_fragmentation_high", "ip_fragments_incomplete", "icmp_frag_needed", "mss_low",
      "ipsec_outer_fragmentation")),
    (("arp", "duplicad", "spoof"),
     "arp",
     "Tráfico ARP",
     ("ip_duplicate", "arp_storm")),
    (("lent", "latencia", "tarda"),
     "tcp.analysis.ack_rtt > 0.2 || dns.time > 0.5",
     "Respuestas lentas (TCP y DNS)",
     ("tcp_slow_handshake", "dns_slow")),
]


def _normalize(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text.lower())
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def demo_query(question: str, analysis: AnalysisResult, lang: str = "es") -> Dict[str, Any]:
    normalized = _normalize(question)
    display_filter, explanation, issue_types = "ip", "Todo el tráfico IP", ()
    for keywords, rule_filter, rule_explanation, rule_types in _QUERY_RULES:
        if any(keyword in normalized for keyword in keywords):
            display_filter, explanation, issue_types = (
                rule_filter, rule_explanation, rule_types,
            )
            break

    matched_issues = [i.id for i in analysis.issues if i.type in issue_types]
    matched_streams = sorted({
        int(i.evidence["stream_id"]) for i in analysis.issues
        if i.id in set(matched_issues) and isinstance(i.evidence.get("stream_id"), int)
    })
    return {
        "filter": display_filter,
        "explanation": "%s %s" % (explanation, _demo(lang)["suffix"]),
        "matched_tcp_streams": matched_streams,
        "matched_issue_ids": matched_issues,
        "model": "demo",
    }
