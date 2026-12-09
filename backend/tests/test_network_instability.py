"""Network instability: STP topology changes, HSRP/VRRP failovers, OSPF churn
and routing loops. Unit tests on StabilityState plus a synthetic capture run
through tshark to check the fields the engine reads."""
from __future__ import annotations

import pytest

from app import config
from app.analysis.engine import CaptureState, analyze_pcap
from app.analysis.stability import StabilityState, track, track_loop
from app.detectors import fhrp_failover, ospf_changes, routing_loop, stp_topology_change
from app.tshark import find_tshark
from tests.pcap_builder import hsrp, ospf, stp_bpdu, udp, vrrp, write_pcap

R1 = bytes.fromhex("00000c000001")
R2 = bytes.fromhex("00000c000002")
HOST = bytes.fromhex("020000000001")


def _eth(dst: bytes, src: bytes, payload: bytes) -> bytes:
    return dst + src + b"\x08\x00" + payload


def _mcast(last: int) -> bytes:
    return bytes.fromhex("01005e0000%02x" % last)


def _state(stability: StabilityState) -> CaptureState:
    state = CaptureState(first_ts=0.0, last_ts=600.0)
    state.stability = stability
    return state


# ---- STP --------------------------------------------------------------------
def _stp(layers_ts):
    s = StabilityState()
    for ts, layers in layers_ts:
        track(s, layers, ["eth", "llc", "stp"], None, ts)
    return s


class TestStp:
    def test_one_change_is_info(self):
        s = _stp([(1.0, {"stp_type": ["0x80"]}), (3.0, {"stp_type": ["0x00"], "stp_flags_tc": ["True"]}),
                  (5.0, {"stp_type": ["0x00"], "stp_flags_tc": ["True"]})])
        issues = stp_topology_change.detect(_state(s))
        assert len(issues) == 1
        assert issues[0].severity == "info"
        assert issues[0].evidence["episodes"] == 1
        assert issues[0].evidence["tcn_bpdus"] == 1

    def test_repeated_changes_warn(self):
        gap = config.STP_TC_EPISODE_GAP_S + 5
        s = _stp([(i * gap, {"stp_type": ["128"]}) for i in range(config.STP_TC_WARN_EPISODES)])
        issue = stp_topology_change.detect(_state(s))[0]
        assert issue.severity == "warning"
        assert issue.evidence["episodes"] == config.STP_TC_WARN_EPISODES

    def test_plain_bpdus_are_quiet(self):
        s = _stp([(i, {"stp_type": ["0x00"], "stp_flags_tc": ["False"]}) for i in range(10)])
        assert stp_topology_change.detect(_state(s)) == []


# ---- HSRP / VRRP --------------------------------------------------------------
def _hsrp(src, ts, state="16", opcode="0", group="1"):
    return ts, src, {"hsrp_state": [state], "hsrp_opcode": [opcode], "hsrp_group": [group],
                     "hsrp_virt_ip": ["10.0.0.1"]}


def _feed(events, chain):
    s = StabilityState()
    for ts, src, layers in events:
        track(s, layers, chain, src, ts)
    return s


class TestFhrp:
    def test_steady_active_router_is_quiet(self):
        s = _feed([_hsrp("10.0.0.2", t * 3.0) for t in range(10)] +
                  [_hsrp("10.0.0.3", t * 3.0 + 1, state="8") for t in range(10)],
                  ["eth", "ip", "udp", "hsrp"])
        assert fhrp_failover.detect(_state(s)) == []

    def test_one_failover_is_info(self):
        events = [_hsrp("10.0.0.2", t * 3.0) for t in range(5)]
        events += [_hsrp("10.0.0.3", 30 + t * 3.0) for t in range(5)]
        s = _feed(events, ["eth", "ip", "udp", "hsrp"])
        issue = fhrp_failover.detect(_state(s))[0]
        assert issue.type == "fhrp_active_change"
        assert issue.severity == "info"
        assert issue.evidence["changes"] == 1
        assert issue.evidence["active_sequence"] == ["10.0.0.2", "10.0.0.3"]
        assert issue.evidence["virtual_ip"] == "10.0.0.1"

    def test_two_active_routers_alternating_warn(self):
        events = []
        for t in range(6):
            events.append(_hsrp("10.0.0.2", t * 3.0))
            events.append(_hsrp("10.0.0.3", t * 3.0 + 1))
        s = _feed(events, ["eth", "ip", "udp", "hsrp"])
        issue = fhrp_failover.detect(_state(s))[0]
        assert issue.severity == "warning"
        assert issue.evidence["changes"] >= config.FHRP_FLAP_MIN_CHANGES

    def test_hsrp2_active_state_is_six(self):
        events = [(0.0, "10.0.0.2", {"hsrp2_state": ["6"], "hsrp2_group": ["10"]}),
                  (9.0, "10.0.0.3", {"hsrp2_state": ["6"], "hsrp2_group": ["10"]}),
                  (12.0, "10.0.0.4", {"hsrp2_state": ["5"], "hsrp2_group": ["10"]})]
        s = _feed(events, ["eth", "ip", "udp", "hsrp2"])
        issue = fhrp_failover.detect(_state(s))[0]
        assert issue.evidence["protocol"] == "hsrp2"
        assert issue.evidence["active_sequence"] == ["10.0.0.2", "10.0.0.3"]

    def test_coup_and_resign_are_reported(self):
        events = [_hsrp("10.0.0.2", 0.0), _hsrp("10.0.0.3", 1.0, opcode="1"),
                  _hsrp("10.0.0.2", 1.1, opcode="2")]
        s = _feed(events, ["eth", "ip", "udp", "hsrp"])
        issue = fhrp_failover.detect(_state(s))[0]
        assert issue.evidence["coups"] == 1 and issue.evidence["resigns"] == 1

    def test_vrrp_master_change_and_priority_zero(self):
        events = [(0.0, "10.0.1.2", {"vrrp_virt_rtr_id": ["7"], "vrrp_prio": ["110"]}),
                  (5.0, "10.0.1.2", {"vrrp_virt_rtr_id": ["7"], "vrrp_prio": ["0"]}),
                  (5.5, "10.0.1.3", {"vrrp_virt_rtr_id": ["7"], "vrrp_prio": ["100"]})]
        s = _feed(events, ["eth", "ip", "vrrp"])
        issue = fhrp_failover.detect(_state(s))[0]
        assert issue.evidence["protocol"] == "vrrp" and issue.evidence["group"] == "7"
        assert issue.evidence["changes"] == 1 and issue.evidence["resigns"] == 1


# ---- OSPF ---------------------------------------------------------------------
class TestOspf:
    def _ospf(self, events):
        return _feed([(ts, "10.0.2.1", {"ospf_msg": [str(m)], "ospf_srcrouter": [rid]})
                      for ts, rid, m in events], ["eth", "ip", "ospf"])

    def test_hellos_are_quiet(self):
        assert ospf_changes.detect(_state(self._ospf([(t, "1.1.1.1", 1) for t in range(20)]))) == []

    def test_one_adjacency_is_info(self):
        issue = ospf_changes.detect(_state(self._ospf([(1.0, "1.1.1.1", 2), (1.1, "1.1.1.1", 2)])))[0]
        assert issue.severity == "info"
        assert issue.evidence["routers"][0]["adjacencies"] == 1

    def test_adjacency_forming_again_warns(self):
        gap = config.OSPF_ADJACENCY_GAP_S + 1
        issue = ospf_changes.detect(_state(self._ospf([(1.0, "1.1.1.1", 2), (1.0 + gap, "1.1.1.1", 2)])))[0]
        assert issue.severity == "warning"
        assert issue.evidence["flapping"] == ["1.1.1.1"]

    def test_few_ls_updates_are_quiet(self):
        events = [(t, "2.2.2.2", 4) for t in range(config.OSPF_LSU_MIN - 1)]
        assert ospf_changes.detect(_state(self._ospf(events))) == []


# ---- routing loop -------------------------------------------------------------
class TestRoutingLoop:
    def _loop(self, ttls, gap=0.001, key=("k",)):
        s = StabilityState()
        for i, ttl in enumerate(ttls):
            track_loop(s, key, str(ttl), "10.9.9.9", "172.16.5.5", 1.0 + i * gap)
        return s

    def test_three_laps_with_falling_ttl_is_a_loop(self):
        issue = routing_loop.detect(_state(self._loop([60, 58, 56, 54])))[0]
        assert issue.type == "routing_loop"
        assert issue.severity == "warning"
        assert issue.evidence["packets"] == 1
        assert issue.evidence["max_copies"] == 4
        assert issue.evidence["min_ttl"] == 54

    def test_router_capturing_two_interfaces_is_not_a_loop(self):
        assert routing_loop.detect(_state(self._loop([64, 63]))) == []

    def test_mirror_copies_with_same_ttl_are_not_a_loop(self):
        assert routing_loop.detect(_state(self._loop([64, 64, 64, 64]))) == []

    def test_copies_far_apart_are_not_a_loop(self):
        gap = config.ROUTING_LOOP_WINDOW_S + 1
        assert routing_loop.detect(_state(self._loop([60, 58, 56], gap=gap))) == []

    def test_many_looping_packets_are_critical(self):
        s = StabilityState()
        for n in range(config.ROUTING_LOOP_CRIT_PACKETS):
            for i, ttl in enumerate((60, 58, 56)):
                track_loop(s, ("k", n), str(ttl), "10.9.9.9", "172.16.5.5", n + i * 0.001)
        assert routing_loop.detect(_state(s))[0].severity == "critical"


# ---- end to end -----------------------------------------------------------------
class TestEndToEnd:
    @pytest.fixture
    def issues(self, tmp_path):
        tshark = find_tshark()
        if not tshark:
            pytest.skip("tshark not installed")
        gap = config.STP_TC_EPISODE_GAP_S + 5
        pkts = []
        for i in range(config.STP_TC_WARN_EPISODES):
            pkts.append((1.0 + i * gap, stp_bpdu(R1, tcn=True)))
            pkts.append((1.5 + i * gap, stp_bpdu(R1, tc_flag=True)))
        for t in range(5):
            pkts.append((2.0 + t * 3, _eth(_mcast(2), R1, hsrp("10.0.0.2", 1, 16, "10.0.0.1"))))
        pkts.append((20.0, _eth(_mcast(2), R2, hsrp("10.0.0.3", 1, 16, "10.0.0.1", opcode=1))))
        pkts.append((20.1, _eth(_mcast(2), R1, hsrp("10.0.0.2", 1, 16, "10.0.0.1", opcode=2))))
        pkts.append((23.0, _eth(_mcast(2), R2, hsrp("10.0.0.3", 1, 16, "10.0.0.1"))))
        pkts.append((24.0, _eth(_mcast(0x12), R1, vrrp("10.0.1.2", 7, 110, "10.0.1.1"))))
        pkts.append((30.0, _eth(_mcast(0x12), R2, vrrp("10.0.1.3", 7, 100, "10.0.1.1"))))
        pkts.append((25.0, _eth(_mcast(5), R1, ospf("10.0.2.1", "224.0.0.5", "1.1.1.1", 2))))
        pkts.append((25.1, _eth(_mcast(5), R1, ospf("10.0.2.1", "224.0.0.5", "1.1.1.1", 1))))
        for i, ttl in enumerate((60, 58, 56, 54)):
            pkts.append((40.0 + i * 0.002, _eth(R2, R1, udp("10.9.9.9", "172.16.5.5", 40000, 40001,
                                                           b"x" * 20, ip_id=777, ttl=ttl))))
        pkts.sort(key=lambda p: p[0])
        pcap = tmp_path / "instability.pcap"
        write_pcap(str(pcap), pkts)
        result = analyze_pcap(tshark, str(pcap), "instability.pcap", pcap.stat().st_size)
        return {i.type + ":" + i.id: i for i in result.issues}

    def test_stp(self, issues):
        issue = issues["stp_topology_change:stp-topology-change"]
        assert issue.severity == "warning"
        assert issue.evidence["tcn_bpdus"] == config.STP_TC_WARN_EPISODES
        assert issue.evidence["tc_flag_bpdus"] == config.STP_TC_WARN_EPISODES

    def test_hsrp(self, issues):
        issue = issues["fhrp_active_change:fhrp-hsrp-1"]
        assert issue.evidence["active_sequence"] == ["10.0.0.2", "10.0.0.3"]
        assert issue.evidence["coups"] == 1 and issue.evidence["resigns"] == 1
        assert issue.evidence["virtual_ip"] == "10.0.0.1"

    def test_vrrp(self, issues):
        issue = issues["fhrp_active_change:fhrp-vrrp-7"]
        assert issue.evidence["active_sequence"] == ["10.0.1.2", "10.0.1.3"]

    def test_ospf(self, issues):
        issue = issues["ospf_topology_change:ospf-changes"]
        assert issue.evidence["routers"][0]["router"] == "1.1.1.1"
        assert issue.evidence["routers"][0]["adjacencies"] == 1

    def test_routing_loop(self, issues):
        issue = issues["routing_loop:routing-loop-10.9.9.9-172.16.5.5"]
        assert issue.evidence["max_copies"] == 4 and issue.evidence["min_ttl"] == 54
