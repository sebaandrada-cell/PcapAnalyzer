"""Where the capture was plugged in: switch, port and VLAN, gateway, DHCP.

* LLDP and CDP: a managed switch announces on every port its name, the port
  the frame leaves from, the port VLAN and a management address. The frames
  are link-local (never forwarded), so the announcement the capture receives
  names the switch port it was taken on. Several different announcements mean
  a mirror port, a hub, an IP phone in between or a capture on several links.
* Gateway: the MAC address that carries the traffic between private and
  public addresses, mapped to its IP through ARP or the DHCP router option.
* DHCP: router and DNS servers handed out in OFFER/ACK.

Only infrastructure metadata is kept (names, port labels, VLAN, addresses);
the LLDP system description and CDP software version, which carry firmware
details, are never read. Every string is untrusted and sanitised.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Union

from .. import config
from ..models import GatewayGuess, NetworkLocation, NetworkNeighbor
from ..tshark import field as fget


@dataclass
class NeighborState:
    protocol: str
    source_mac: str
    port: str
    name: str = ""
    port_description: str = ""
    vlan: Optional[int] = None
    mgmt_ip: str = ""
    platform: str = ""
    packets: int = 0
    first_ts: float = 0.0


@dataclass
class TopologyState:
    neighbors: Dict[Tuple[str, str, str], NeighborState] = field(default_factory=dict)
    # MAC -> frames it carried between a private and a public address
    gateway_macs: Dict[str, int] = field(default_factory=dict)
    dhcp_routers: Set[str] = field(default_factory=set)
    dhcp_dns: Set[str] = field(default_factory=set)
    truncated: bool = False


def _clean(value: Optional[str], max_len: int = 128) -> str:
    if not value:
        return ""
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text.strip()[:max_len]


def _vlan(value: Optional[str]) -> Optional[int]:
    try:
        vid = int(value) if value is not None else None
    except ValueError:
        return None
    return vid if vid is not None and 0 < vid < 4095 else None


def _ip_text(value: Optional[str]) -> str:
    try:
        return str(ipaddress.ip_address(value)) if value else ""
    except ValueError:
        return ""


# Where the anonymised export (app/anonymize) puts public addresses. Both ranges
# are reserved, so no real network uses them.
_ANONYMISED_PUBLIC = (ipaddress.ip_network("240.0.0.0/4"), ipaddress.ip_network("2001:db8::/32"))


def is_anonymised_public(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    return any(ip in net for net in _ANONYMISED_PUBLIC)


def _scope(addr: Optional[str]) -> Optional[str]:
    """'private', 'public' or None (multicast, link-local, unparsable...)."""
    if not addr:
        return None
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if ip.is_multicast or ip.is_link_local or ip.is_loopback or ip.is_unspecified:
        return None
    if ip.version == 4 and ip == ipaddress.IPv4Address("255.255.255.255"):
        return None
    if is_anonymised_public(ip):
        return "public"
    if ip.is_private or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")):
        return "private"
    return "public" if ip.is_global else None


def _neighbor(state: TopologyState, protocol: str, source_mac: str, port: str,
              ts: float) -> Optional[NeighborState]:
    key = (protocol, source_mac, port)
    entry = state.neighbors.get(key)
    if entry is None:
        if len(state.neighbors) >= config.MAX_TOPOLOGY_NEIGHBORS:
            state.truncated = True
            return None
        entry = state.neighbors[key] = NeighborState(protocol, source_mac, port, first_ts=ts)
    entry.packets += 1
    return entry


def track(state: TopologyState, layers: dict, chain: List[str], src: Optional[str],
          dst: Optional[str], ts: float) -> None:
    """Feed one packet (called for every non-duplicate packet)."""
    if "lldp" in chain:
        source_mac = _clean(fget(layers, "eth.src"), 32)
        port = _clean(fget(layers, "lldp.port.id") or fget(layers, "lldp.port.id.mac"))
        entry = _neighbor(state, "lldp", source_mac, port, ts)
        if entry is not None:
            entry.name = _clean(fget(layers, "lldp.tlv.system.name")) or entry.name \
                or _clean(fget(layers, "lldp.chassis.id.mac"), 32)
            entry.port_description = _clean(fget(layers, "lldp.port.desc")) or entry.port_description
            entry.vlan = _vlan(fget(layers, "lldp.ieee.802_1.port_vlan.id")) or entry.vlan
            entry.mgmt_ip = _ip_text(fget(layers, "lldp.mgn.addr.ip4")) or entry.mgmt_ip
        return
    if "cdp" in chain:
        source_mac = _clean(fget(layers, "eth.src"), 32)
        port = _clean(fget(layers, "cdp.portid"))
        entry = _neighbor(state, "cdp", source_mac, port, ts)
        if entry is not None:
            entry.name = _clean(fget(layers, "cdp.deviceid")) or entry.name
            entry.platform = _clean(fget(layers, "cdp.platform")) or entry.platform
            entry.vlan = _vlan(fget(layers, "cdp.native_vlan")) or entry.vlan
            entry.mgmt_ip = _ip_text(fget(layers, "cdp.nrgyz.ip_address")) or entry.mgmt_ip
        return

    dhcp_type = fget(layers, "dhcp.option.dhcp")
    if dhcp_type in ("2", "5"):  # OFFER, ACK
        for name, bucket in (("dhcp.option.router", state.dhcp_routers),
                             ("dhcp.option.domain_name_server", state.dhcp_dns)):
            for value in _as_list(layers, name):
                ip = _ip_text(value)
                if ip and len(bucket) < config.MAX_TOPOLOGY_DHCP_ADDRESSES:
                    bucket.add(ip)

    src_scope, dst_scope = _scope(src), _scope(dst)
    if src_scope and dst_scope and src_scope != dst_scope:
        # Private -> public leaves through the gateway (its MAC is eth.dst);
        # public -> private arrives from it (eth.src).
        mac = fget(layers, "eth.dst") if src_scope == "private" else fget(layers, "eth.src")
        mac = _clean(mac, 32)
        if mac:
            if mac in state.gateway_macs or len(state.gateway_macs) < config.MAX_TOPOLOGY_GATEWAY_MACS:
                state.gateway_macs[mac] = state.gateway_macs.get(mac, 0) + 1
            else:
                state.truncated = True


def _as_list(layers: dict, name: str) -> List[str]:
    value = layers.get(name.replace(".", "_"))
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def build(state: TopologyState, arp_map: Dict[str, Dict[str, int]],
          first_ts: float) -> NetworkLocation:
    neighbors = sorted(state.neighbors.values(), key=lambda n: (-n.packets, n.first_ts))
    rows = [
        NetworkNeighbor(
            protocol=n.protocol, name=n.name, port=n.port,
            port_description=n.port_description, vlan=n.vlan, mgmt_ip=n.mgmt_ip,
            platform=n.platform, source_mac=n.source_mac, packets=n.packets,
            first_seen=round(max(0.0, n.first_ts - first_ts), 3),
        )
        for n in neighbors
    ]
    gateway = None
    total = sum(state.gateway_macs.values())
    if total >= config.TOPOLOGY_GATEWAY_MIN_PACKETS:
        mac, packets = max(state.gateway_macs.items(), key=lambda item: item[1])
        mac_l = mac.lower()
        ips = sorted(
            (count, ip) for ip, macs in arp_map.items()
            for m, count in macs.items() if m.lower() == mac_l
        )
        ip = ips[-1][1] if ips else ""
        gateway = GatewayGuess(
            mac=mac, ip=ip, packets=packets,
            share_pct=round(100.0 * packets / total, 1),
            matches_dhcp=bool(ip) and ip in state.dhcp_routers,
        )
    return NetworkLocation(
        neighbors=rows,
        gateway=gateway,
        dhcp_routers=sorted(state.dhcp_routers),
        dhcp_dns_servers=sorted(state.dhcp_dns),
    )
