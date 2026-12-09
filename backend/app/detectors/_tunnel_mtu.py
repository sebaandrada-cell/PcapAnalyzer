"""Tunnel MTU inference shared by the tunnel MTU detectors.

The path MTU between two tunnel peers comes from the capture: an ICMP
Fragmentation Needed quoting a packet between them (exact), or the first
fragment of an outer packet that a hop had to fragment (the hop's MTU is at
least that size). The encapsulation overhead is measured when the inner IP
header is visible (GRE, decrypted ESP) and estimated per tunnel type
otherwise. Tunnel MTU = path MTU - overhead."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .. import config

# IKE carries no user data: its MTU is not the tunnel's.
_DATA_TUNNELS = ("esp", "gre", "wireguard", "openvpn", "l2tp", "teredo")

TunnelKey = Tuple[str, Tuple[str, str]]


@dataclass
class TunnelMtu:
    key: TunnelKey
    tunnel: object  # engine.TunnelState
    path_mtu: Optional[int] = None
    path_mtu_source: Optional[str] = None  # icmp | fragmentation
    first_icmp_ts: Optional[float] = None
    overhead: Optional[int] = None
    overhead_measured: bool = False

    @property
    def pair(self) -> Tuple[str, str]:
        return self.key[1]

    @property
    def tunnel_mtu(self) -> Optional[int]:
        if self.path_mtu is None or self.overhead is None:
            return None
        return self.path_mtu - self.overhead


def estimated_overhead(tunnel) -> Optional[int]:
    if tunnel.type == "esp":
        return config.TUNNEL_OVERHEAD_ESP + (config.TUNNEL_OVERHEAD_NAT_T if tunnel.nat_t else 0)
    return {"gre": config.TUNNEL_OVERHEAD_GRE,
            "wireguard": config.TUNNEL_OVERHEAD_WIREGUARD}.get(tunnel.type)


def _path_mtu(state, pair: Tuple[str, str]):
    """(mtu, source, first ICMP time) for traffic between the two peers."""
    peers = set(pair)
    icmp = [e for e in state.icmp_frag_events
            if e.mtu > 0 and e.quoted_src and e.quoted_dst
            and {e.quoted_src, e.quoted_dst} == peers]
    frags = [g.first_len for (src, dst, _id, _proto), g in state.frag_groups.items()
             if {src, dst} == peers and g.has_first and g.first_len > 0]
    first_icmp_ts = min((e.ts for e in icmp), default=None)
    icmp_mtu = min((e.mtu for e in icmp), default=None)
    frag_mtu = min(frags, default=None)
    if icmp_mtu is not None and (frag_mtu is None or icmp_mtu <= frag_mtu):
        return icmp_mtu, "icmp", first_icmp_ts
    if frag_mtu is not None:
        return frag_mtu, "fragmentation", first_icmp_ts
    return None, None, None


def infer(state) -> Dict[TunnelKey, TunnelMtu]:
    result: Dict[TunnelKey, TunnelMtu] = {}
    for key, tunnel in state.tunnels.items():
        if tunnel.type not in _DATA_TUNNELS:
            continue
        info = TunnelMtu(key=key, tunnel=tunnel)
        info.path_mtu, info.path_mtu_source, info.first_icmp_ts = _path_mtu(state, key[1])
        if tunnel.overhead:
            info.overhead, info.overhead_measured = tunnel.overhead, True
        else:
            info.overhead = estimated_overhead(tunnel)
        result[key] = info
    return result


def tunnel_label(info: TunnelMtu, lang: str = "es") -> str:
    names = {"esp": "IPsec (ESP)", "gre": "GRE", "wireguard": "WireGuard",
             "openvpn": "OpenVPN", "l2tp": "L2TP", "teredo": "Teredo"}
    name = names.get(info.tunnel.type, info.tunnel.type)
    if info.tunnel.type == "esp" and info.tunnel.nat_t:
        name = "IPsec (ESP en UDP 4500)" if lang == "es" else "IPsec (ESP in UDP 4500)"
    return name


def overhead_text(info: TunnelMtu, lang: str = "es") -> str:
    if info.overhead_measured:
        return ("%d bytes, medido en la captura" % info.overhead if lang == "es"
                else "%d bytes, measured in the capture" % info.overhead)
    if info.tunnel.type == "esp":
        udp_es = " más 8 de la cabecera UDP de NAT-T" if info.tunnel.nat_t else ""
        udp_en = " plus 8 for the NAT-T UDP header" if info.tunnel.nat_t else ""
        return ("%d bytes, estimado: ESP ocupa entre 54 y 77 según el cifrado%s"
                % (info.overhead, udp_es) if lang == "es" else
                "%d bytes, estimated: ESP takes 54 to 77 depending on the cipher%s"
                % (info.overhead, udp_en))
    return ("%d bytes, estimado para %s" % (info.overhead, tunnel_label(info, lang))
            if lang == "es" else
            "%d bytes, estimated for %s" % (info.overhead, tunnel_label(info, lang)))


def source_text(info: TunnelMtu, lang: str = "es") -> str:
    if info.path_mtu_source == "icmp":
        return ("un ICMP Fragmentation Needed sobre el tráfico del túnel" if lang == "es"
                else "an ICMP Fragmentation Needed about the tunnel traffic")
    if info.path_mtu_source == "fragmentation":
        return ("el tamaño del primer fragmento de los paquetes del túnel" if lang == "es"
                else "the size of the first fragment of the tunnel packets")
    return ("el MTU Ethernet habitual (no hay ICMP ni fragmentos que lo confirmen)"
            if lang == "es" else
            "the usual Ethernet MTU (no ICMP or fragments confirm it)")


def tunnel_evidence(info: TunnelMtu) -> dict:
    return {
        "tunnel_type": info.tunnel.type,
        "peer_a": info.pair[0],
        "peer_b": info.pair[1],
        "nat_t": info.tunnel.nat_t,
        "path_mtu": info.path_mtu,
        "path_mtu_source": info.path_mtu_source,
        "overhead": info.overhead,
        "overhead_measured": info.overhead_measured,
    }


def sorted_infos(infos: Dict[TunnelKey, TunnelMtu]) -> List[TunnelMtu]:
    return [infos[key] for key in sorted(infos)]
