"""Network instability: STP topology changes, HSRP/VRRP failovers, OSPF churn
and routing loops.

These are the conditions Wireshark's default colouring rules paint black
("Spanning Tree Topology Change", "HSRP State Change", "OSPF State Change",
"IPv4 TTL low or unexpected"). The conditions are re-implemented here with our
own logic; nothing is copied from Wireshark's colorfilters file.

* STP: a TCN BPDU, or a configuration/RST BPDU with the Topology Change flag.
  Flags repeat for tens of seconds after one change, so events are grouped
  into episodes separated by a quiet gap.
* HSRP (v1 and v2) and VRRP: who claims to be the active/master router of each
  group over time, plus HSRP coup/resign messages and VRRP priority 0 (master
  stepping down). Two routers that both believe they are active alternate in
  the list of holders, so many changes point to a split brain or a flap.
* OSPF: Database Description packets mean an adjacency is (re)forming; LS
  Updates carry topology changes. Hellos are ignored.
* Routing loop: the same IP packet (same identity as the duplicate detector
  uses) seen three or more times with a lower TTL each time. Two copies with
  TTL n and n-1 are normal on a router capturing on several interfaces.

Only addresses, group numbers and counters are kept.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .. import config
from ..tshark import field as fget

HSRP_ACTIVE = {"hsrp": 16, "hsrp2": 6}
HSRP_COUP, HSRP_RESIGN = 1, 2


@dataclass
class Episodes:
    """Timestamps grouped into bursts separated by more than ``gap`` seconds."""

    count: int = 0
    events: int = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None

    def add(self, ts: float, gap: float) -> None:
        if self.last_ts is None or ts - self.last_ts > gap:
            self.count += 1
        if self.first_ts is None:
            self.first_ts = ts
        self.events += 1
        self.last_ts = ts


@dataclass
class StpState:
    episodes: Episodes = field(default_factory=Episodes)
    tcn: int = 0
    tc_flags: int = 0
    senders: Set[str] = field(default_factory=set)   # bridge ids or MACs


@dataclass
class RedundancyGroup:
    protocol: str                       # hsrp | hsrp2 | vrrp
    group: str
    virtual_ip: str = ""
    # active/master claims in order: (source, first_ts, last_ts)
    holders: List[List] = field(default_factory=list)
    coups: int = 0
    resigns: int = 0                    # HSRP resign or VRRP priority 0


@dataclass
class OspfRouter:
    dbd: int = 0
    lsu: int = 0
    dbd_episodes: Episodes = field(default_factory=Episodes)


@dataclass
class LoopCandidate:
    ttls: List[int] = field(default_factory=list)
    last_ts: float = 0.0
    src: str = ""
    dst: str = ""


@dataclass
class StabilityState:
    stp: StpState = field(default_factory=StpState)
    groups: Dict[Tuple[str, str], RedundancyGroup] = field(default_factory=dict)
    ospf: Dict[str, OspfRouter] = field(default_factory=dict)
    loop_recent: "OrderedDict[tuple, LoopCandidate]" = field(default_factory=OrderedDict)
    # (src, dst) -> [looping packets, highest copy count, lowest TTL seen]
    loops: Dict[Tuple[str, str], List[int]] = field(default_factory=dict)
    truncated: bool = False


def _int(value: Optional[str], base: int = 10) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value, base)
    except ValueError:
        return None


def _true(value: Optional[str]) -> bool:
    return value in ("1", "True", "true")


def _track_stp(state: StpState, layers: dict, ts: float) -> None:
    bpdu_type = _int(fget(layers, "stp.type"))
    tcn = bpdu_type == 0x80
    tc = _true(fget(layers, "stp.flags.tc"))
    if not (tcn or tc):
        return
    state.episodes.add(ts, config.STP_TC_EPISODE_GAP_S)
    if tcn:
        state.tcn += 1
    else:
        state.tc_flags += 1
    sender = fget(layers, "stp.bridge.hw") or fget(layers, "eth.src") or "?"
    if len(state.senders) < 16:
        state.senders.add(str(sender)[:32])


def _group(state: StabilityState, protocol: str, group: Optional[str]) -> Optional[RedundancyGroup]:
    key = (protocol, group or "?")
    entry = state.groups.get(key)
    if entry is None:
        if len(state.groups) >= config.MAX_STABILITY_GROUPS:
            state.truncated = True
            return None
        entry = state.groups[key] = RedundancyGroup(protocol, group or "?")
    return entry


def _claim(entry: RedundancyGroup, src: str, ts: float) -> None:
    """Record that ``src`` announced itself as active/master at ``ts``."""
    if entry.holders and entry.holders[-1][0] == src:
        entry.holders[-1][2] = ts
        return
    if len(entry.holders) < config.MAX_FHRP_HOLDER_CHANGES:
        entry.holders.append([src, ts, ts])


def _track_fhrp(state: StabilityState, layers: dict, chain: List[str], src: str, ts: float) -> None:
    for proto in ("hsrp2", "hsrp"):
        if proto not in chain:
            continue
        entry = _group(state, proto, fget(layers, proto + ".group"))
        if entry is None:
            return
        entry.virtual_ip = entry.virtual_ip or (fget(layers, proto + ".virt_ip") or "")
        opcode = _int(fget(layers, proto + ".opcode"))
        if opcode == HSRP_COUP:
            entry.coups += 1
        elif opcode == HSRP_RESIGN:
            entry.resigns += 1
        if _int(fget(layers, proto + ".state")) == HSRP_ACTIVE[proto] and opcode != HSRP_RESIGN:
            _claim(entry, src, ts)
        return
    if "vrrp" in chain:
        entry = _group(state, "vrrp", fget(layers, "vrrp.virt_rtr_id"))
        if entry is None:
            return
        entry.virtual_ip = entry.virtual_ip or (fget(layers, "vrrp.ip_addr") or "")
        if _int(fget(layers, "vrrp.prio")) == 0:
            entry.resigns += 1
        else:
            _claim(entry, src, ts)  # only the master sends advertisements


def _track_ospf(state: StabilityState, layers: dict, src: str, ts: float) -> None:
    msg = _int(fget(layers, "ospf.msg"))
    if msg not in (2, 4):
        return
    router = fget(layers, "ospf.srcrouter") or src
    entry = state.ospf.get(router)
    if entry is None:
        if len(state.ospf) >= config.MAX_STABILITY_GROUPS:
            state.truncated = True
            return
        entry = state.ospf[router] = OspfRouter()
    if msg == 2:
        entry.dbd += 1
        entry.dbd_episodes.add(ts, config.OSPF_ADJACENCY_GAP_S)
    else:
        entry.lsu += 1


def track_loop(state: StabilityState, key: Optional[tuple], ttl: Optional[str],
               src: Optional[str], dst: Optional[str], ts: float) -> None:
    """Same packet identity seen again with a lower TTL (see module doc)."""
    if key is None or ttl is None:
        return
    value = _int(ttl)
    if value is None:
        return
    entry = state.loop_recent.get(key)
    if entry is not None and ts - entry.last_ts > config.ROUTING_LOOP_WINDOW_S:
        entry = None
    if entry is None:
        entry = LoopCandidate(ttls=[value], last_ts=ts, src=src or "?", dst=dst or "?")
        state.loop_recent[key] = entry
        state.loop_recent.move_to_end(key)
        if len(state.loop_recent) > config.ROUTING_LOOP_TRACK:
            state.loop_recent.popitem(last=False)
        return
    entry.last_ts = ts
    if value >= entry.ttls[-1]:
        return  # a copy (mirror) or a retransmission, not a lap of a loop
    entry.ttls.append(value)
    if len(entry.ttls) < config.ROUTING_LOOP_MIN_COPIES:
        return
    pair = (entry.src, entry.dst)
    stats = state.loops.get(pair)
    if stats is None:
        if len(state.loops) >= config.MAX_STABILITY_GROUPS:
            state.truncated = True
            return
        stats = state.loops[pair] = [0, 0, value]
    if len(entry.ttls) == config.ROUTING_LOOP_MIN_COPIES:
        stats[0] += 1
    stats[1] = max(stats[1], len(entry.ttls))
    stats[2] = min(stats[2], value)


def track(state: StabilityState, layers: dict, chain: List[str], src: Optional[str],
          ts: float) -> None:
    """Feed one non-duplicate packet."""
    if "stp" in chain:
        _track_stp(state.stp, layers, ts)
        return
    if not src:
        return
    if "hsrp" in chain or "hsrp2" in chain or "vrrp" in chain:
        _track_fhrp(state, layers, chain, src, ts)
    elif "ospf" in chain:
        _track_ospf(state, layers, src, ts)

