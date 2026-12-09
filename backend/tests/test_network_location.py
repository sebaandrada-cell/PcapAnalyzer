"""Where the capture was plugged in: LLDP/CDP neighbours, gateway, DHCP options.

A synthetic capture runs through tshark to check the fields the engine reads
(they must exist in every supported tshark), plus unit tests on TopologyState.
"""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.analysis.topology import TopologyState, build, track
from app.tshark import FIELDS, find_tshark
from tests.pcap_builder import (
    ACK, MAC_A, MAC_BCAST, SYN, arp_announce, cdp, dhcp, lldp, tcp, udp, write_pcap,
)

SWITCH_PORT_MAC = bytes.fromhex("00112233440c")
SWITCH_CHASSIS = bytes.fromhex("001122334400")
CISCO_PORT_MAC = bytes.fromhex("00aabbccdd0c")
GATEWAY_MAC = bytes.fromhex("02000000fe01")
OTHER_ROUTER_MAC = bytes.fromhex("02000000fe02")
HOST = "192.168.1.20"
GATEWAY_IP = "192.168.1.1"


def _eth(dst: bytes, src: bytes, payload: bytes) -> bytes:
    return dst + src + b"\x08\x00" + payload


def _packets(with_cdp: bool = False):
    pkts = [
        (1.0, lldp(SWITCH_PORT_MAC, SWITCH_CHASSIS, "Gi1/0/12", "SW-PLANTA2", "Puesto 2.14",
                   20, "10.20.0.2", system_desc="Cisco IOS Software, Version 15.2(7)E8")),
        (31.0, lldp(SWITCH_PORT_MAC, SWITCH_CHASSIS, "Gi1/0/12", "SW-PLANTA2", "Puesto 2.14",
                    20, "10.20.0.2")),
        (1.5, _eth(MAC_BCAST, MAC_A, udp("192.168.1.1", "255.255.255.255", 67, 68,
                                         dhcp(5, 0x4242, MAC_A, HOST, GATEWAY_IP, reply=True,
                                              router=GATEWAY_IP, dns=("192.168.1.53", "1.1.1.1"))))),
        (1.6, arp_announce(GATEWAY_MAC, GATEWAY_IP)),
    ]
    if with_cdp:
        pkts.append((2.0, cdp(CISCO_PORT_MAC, "SW-CORE.corp.local", "GigabitEthernet0/3",
                              "cisco WS-C2960X-48FPD-L", 30, "10.30.0.1")))
    # Traffic to the internet: out through the gateway MAC, back from it.
    for i in range(12):
        ts = 3.0 + i * 0.1
        pkts.append((ts, _eth(GATEWAY_MAC, MAC_A,
                              tcp(HOST, "93.184.215.14", 50000 + i, 443, 1000, 0, SYN))))
        pkts.append((ts + 0.02, _eth(MAC_A, GATEWAY_MAC,
                                     tcp("93.184.215.14", HOST, 443, 50000 + i, 5000, 1001, SYN | ACK))))
    # A second router used for one flow only.
    pkts.append((5.0, _eth(OTHER_ROUTER_MAC, MAC_A, tcp(HOST, "8.8.8.8", 51000, 53, 1, 0, SYN))))
    # LAN traffic never counts towards the gateway.
    for i in range(20):
        pkts.append((6.0 + i * 0.01, _eth(bytes.fromhex("020000000099"), MAC_A,
                                          tcp(HOST, "192.168.1.30", 52000 + i, 445, 1, 0, SYN))))
    return sorted(pkts, key=lambda p: p[0])


def _tshark_or_skip() -> str:
    path = find_tshark()
    if not path:
        pytest.skip("tshark not installed")
    return path


class TestEndToEnd:
    @pytest.fixture
    def result(self, tmp_path):
        tshark = _tshark_or_skip()
        pcap = tmp_path / "location.pcap"
        write_pcap(str(pcap), _packets(with_cdp=True))
        return analyze_pcap(tshark, str(pcap), "location.pcap", pcap.stat().st_size)

    def test_lldp_names_switch_port_and_vlan(self, result):
        loc = result.network_location
        lldp_rows = [n for n in loc.neighbors if n.protocol == "lldp"]
        assert len(lldp_rows) == 1
        row = lldp_rows[0]
        assert row.name == "SW-PLANTA2"
        assert row.port == "Gi1/0/12"
        assert row.port_description == "Puesto 2.14"
        assert row.vlan == 20
        assert row.mgmt_ip == "10.20.0.2"
        assert row.source_mac == "00:11:22:33:44:0c"
        assert row.packets == 2
        assert row.first_seen == 0.0

    def test_cdp_names_switch_port_vlan_and_model(self, result):
        row = next(n for n in result.network_location.neighbors if n.protocol == "cdp")
        assert row.name == "SW-CORE.corp.local"
        assert row.port == "GigabitEthernet0/3"
        assert row.platform == "cisco WS-C2960X-48FPD-L"
        assert row.vlan == 30
        assert row.mgmt_ip == "10.30.0.1"

    def test_firmware_description_is_not_kept(self, result):
        assert "15.2" not in result.network_location.model_dump_json()

    def test_gateway_from_traffic_and_arp(self, result):
        gw = result.network_location.gateway
        assert gw is not None
        assert gw.mac == "02:00:00:00:fe:01"
        assert gw.ip == GATEWAY_IP
        assert gw.packets == 24
        assert gw.share_pct == pytest.approx(96.0)
        assert gw.matches_dhcp is True

    def test_dhcp_router_and_dns(self, result):
        loc = result.network_location
        assert loc.dhcp_routers == [GATEWAY_IP]
        assert loc.dhcp_dns_servers == ["1.1.1.1", "192.168.1.53"]


class TestUnit:
    def _lldp_layers(self, port="Gi1/0/1", name="SW1", vlan="10", src="00:00:00:00:00:01"):
        return {"eth_src": [src], "lldp_port_id": [port], "lldp_tlv_system_name": [name],
                "lldp_ieee_802_1_port_vlan_id": [vlan]}

    def test_strings_from_the_capture_are_cleaned_and_capped(self):
        state = TopologyState()
        track(state, self._lldp_layers(port="Gi1/0/1\x1b[31m", name="SW\x00" + "x" * 500),
              ["eth", "ethertype", "lldp"], None, None, 0.0)
        row = build(state, {}, 0.0).neighbors[0]
        assert "\x1b" not in row.port and "\x00" not in row.name
        assert len(row.name) <= 128

    def test_invalid_vlan_and_address_are_dropped(self):
        state = TopologyState()
        layers = self._lldp_layers(vlan="4095")
        layers["lldp_mgn_addr_ip4"] = ["not-an-ip"]
        track(state, layers, ["eth", "lldp"], None, None, 0.0)
        row = build(state, {}, 0.0).neighbors[0]
        assert row.vlan is None and row.mgmt_ip == ""

    def test_neighbour_count_is_capped(self, monkeypatch):
        monkeypatch.setattr(config, "MAX_TOPOLOGY_NEIGHBORS", 2)
        state = TopologyState()
        for i in range(5):
            track(state, self._lldp_layers(port="Gi1/0/%d" % i), ["eth", "lldp"], None, None, 0.0)
        assert len(state.neighbors) == 2 and state.truncated

    def test_no_gateway_below_the_minimum(self, monkeypatch):
        monkeypatch.setattr(config, "TOPOLOGY_GATEWAY_MIN_PACKETS", 10)
        state = TopologyState()
        for _ in range(3):
            track(state, {"eth_dst": ["aa:aa:aa:aa:aa:aa"]}, ["eth", "ip", "tcp"],
                  "10.0.0.5", "93.184.215.14", 0.0)
        assert build(state, {}, 0.0).gateway is None

    def test_multicast_and_lan_traffic_is_not_a_gateway(self):
        state = TopologyState()
        for dst in ("239.255.255.250", "10.0.0.9", "255.255.255.255", "fe80::1"):
            track(state, {"eth_dst": ["aa:aa:aa:aa:aa:aa"]}, ["eth", "ip", "udp"], "10.0.0.5", dst, 0.0)
        assert state.gateway_macs == {}

    def test_cgnat_addresses_count_as_private(self):
        state = TopologyState()
        track(state, {"eth_dst": ["aa:aa:aa:aa:aa:aa"]}, ["eth", "ip", "tcp"],
              "100.64.1.2", "93.184.215.14", 0.0)
        assert state.gateway_macs == {"aa:aa:aa:aa:aa:aa": 1}

    def test_system_description_is_never_requested(self):
        assert "lldp.tlv.system.desc" not in FIELDS
        assert "cdp.software_version" not in FIELDS
