"""One-way audio: an RTP stream whose other direction never shows up.

The classic VoIP complaint ("I hear them, they don't hear me"). The audio of a
call travels as two independent RTP streams; when only one is seen, the other
side's audio is being sent to an address that does not reach this point of
the network. It usually points to NAT: the SDP announces a private address,
the router's SIP ALG rewrites it badly, or a firewall drops the RTP ports.

Streams from analysis/voip.py (Wireshark's ``rtp,streams``). The way back is
looked for by IP, any port, overlapping in time. When the
capture as a whole only sees one direction, analysis/quality.py softens it.
"""
from __future__ import annotations

import ipaddress
from typing import Dict, List, Tuple

from .. import config
from ..models import Issue


# Addresses that sit behind NAT: RFC 1918, carrier-grade NAT and IPv6 ULA.
# (ipaddress' is_private also counts documentation ranges, which are public here.)
_NAT_RANGES = [ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def _private(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in _NAT_RANGES)


def detect(state) -> List[Issue]:
    streams = state.rtp_streams
    if not streams:
        return []
    by_direction: Dict[Tuple[str, str], list] = {}
    for stream in streams:
        by_direction.setdefault((stream.src, stream.dst), []).append(stream)
    lonely: Dict[Tuple[str, str], list] = {}
    for stream in streams:
        if stream.packets < config.RTP_MIN_PACKETS:
            continue
        # The way back must overlap in time: another call with the same PBX
        # does not carry this call's audio.
        if any(back.start_s <= stream.end_s and stream.start_s <= back.end_s
               for back in by_direction.get((stream.dst, stream.src), [])):
            continue
        lonely.setdefault((stream.src, stream.dst), []).append(stream)
    issues: List[Issue] = []
    for (src, dst), group in sorted(lonely.items()):
        packets = sum(s.packets for s in group)
        seconds = sum(max(0.0, s.end_s - s.start_s) for s in group)
        nat = _private(src) != _private(dst)
        hint_es = ("Uno de los dos extremos tiene IP privada y el otro pública: revisa el NAT, "
                   "desactiva el SIP ALG del router y comprueba que el SDP anuncia la IP pública "
                   "o que la centralita sabe cuál es (external IP / NAT traversal)." if nat else
                   "Revisa que el firewall deje pasar el rango de puertos RTP en los dos sentidos "
                   "y que el SDP de %s anuncie una dirección a la que %s pueda llegar." % (dst, src))
        hint_en = ("One end has a private address and the other a public one: check the NAT, turn "
                   "off the router's SIP ALG and make sure the SDP announces the public IP or the "
                   "PBX knows it (external IP / NAT traversal)." if nat else
                   "Check that the firewall lets the RTP port range through in both directions and "
                   "that %s's SDP announces an address %s can reach." % (dst, src))
        issues.append(Issue(
            id="rtp-one-way-%s-%s" % (src, dst),
            type="rtp_one_way",
            severity="warning",
            title="Audio en un solo sentido: %s → %s" % (src, dst),
            detail=(
                "%s envía audio RTP a %s (%d flujo(s), %d paquetes, %.0f s) pero en la captura "
                "no aparece ningún flujo de vuelta: en %s no se oye a %s, mientras que el audio "
                "de %s sí sale hacia %s. %s"
                % (src, dst, len(group), packets, seconds, src, dst, src, dst, hint_es)
            ),
            title_en="One-way audio: %s → %s" % (src, dst),
            detail_en=(
                "%s sends RTP audio to %s (%d stream(s), %d packets, %.0f s) but no stream comes "
                "back in the capture: %s cannot hear %s, while %s's audio does go out to %s. %s"
                % (src, dst, len(group), packets, seconds, src, dst, src, dst, hint_en)
            ),
            conversation="%s -> %s" % (src, dst),
            evidence={
                "src": src, "dst": dst, "nat_boundary": nat,
                "streams": [{"src_port": s.src_port, "dst_port": s.dst_port, "ssrc": s.ssrc,
                             "codec": s.payload, "packets": s.packets} for s in group[:10]],
            },
        ))
    return issues
