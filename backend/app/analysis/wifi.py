"""Wi-Fi (802.11) health from captures taken in monitor mode.

Only a capture in monitor mode (radiotap or similar headers) carries 802.11
frames: retries, signal strength and the management frames that connect and
disconnect clients. A normal capture on a Wi-Fi interface shows Ethernet
frames and has none of this.

* Retries: per transmitter, the share of data frames with the Retry flag.
* Signal: per transmitter, the average and minimum signal measured by the
  capturing adapter, so it describes the link as heard where the capture
  was taken, not at the access point.
* Disconnections: deauthentication and disassociation frames by sender and
  reason code, failed authentication/association responses by status code,
  and bursts of deauthentications (a deauth attack or a misbehaving AP).
* 4-way handshakes: which of the four EAPOL-Key messages each access point
  and client exchanged, from the Key Information bits alone.
* Roaming: how long a client takes from its reassociation request (or the
  802.11r authentication just before it) until it can send data again, and
  whether it repeated a full 802.1X authentication on the way.
* Airtime: the data rate of each transmitter's data frames, and the channel
  utilisation access points announce in their beacons (QBSS Load element).

Only MAC addresses (the same identifiers the ARP findings already show),
channels and counters are kept. SSIDs, frame bodies and the handshake's
nonces and MIC are not read.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import config
from ..tshark import field as fget

DATA = 2
MGMT = 0
# type_subtype values (type << 4 | subtype) of the frames used.
ASSOC_RESP, REASSOC_REQ, REASSOC_RESP = 0x01, 0x02, 0x03
BEACON, DISASSOC, AUTH, DEAUTH = 0x08, 0x0A, 0x0B, 0x0C
PLAIN_DATA = frozenset({0x20, 0x28})  # Data and QoS Data; not the Null frames
AUTH_FT = 2  # 802.11r Fast BSS Transition authentication algorithm
EAPOL_EAP_PACKET = 0
# EAPOL-Key Key Information bits (IEEE 802.11-2020, 12.7.2).
KI_PAIRWISE, KI_INSTALL, KI_ACK, KI_MIC, KI_SECURE = 0x0008, 0x0040, 0x0080, 0x0100, 0x0200
MAX_ROAMS_PER_CLIENT = 50


@dataclass
class Transmitter:
    data_frames: int = 0
    retries: int = 0
    signal_sum: float = 0.0
    signal_frames: int = 0
    signal_min: Optional[int] = None
    channel: Optional[int] = None
    # Data rate (Mbit/s) -> Data/QoS Data frames sent at it.
    rates: Dict[float, int] = field(default_factory=dict)


@dataclass
class Handshake:
    """4-way handshake messages between one access point and one client."""
    messages: List[int] = field(default_factory=lambda: [0, 0, 0, 0])  # M1..M4 seen
    failed_after_m2: int = 0  # M2 sent, then the AP started over or went quiet
    unanswered_m1: int = 0  # M1 sent, no M2 before the next M1 or the end
    last: int = 0  # last message number seen
    first_ts: float = 0.0
    last_ts: float = 0.0


@dataclass
class PendingRoam:
    ap: str
    start: float
    fast: bool  # 802.11r authentication right before the reassociation
    reassociated_at: Optional[float] = None
    full_eap: bool = False  # EAP exchanged with the new AP during the roam


@dataclass
class Roam:
    ap: str
    ms: float
    fast: bool
    full_eap: bool


@dataclass
class Bss:
    """An access point heard beaconing."""
    beacons: int = 0
    channel: Optional[int] = None
    load_samples: int = 0  # beacons with a QBSS Load element
    load_sum: int = 0  # channel utilisation, 0-255
    load_max: int = 0
    stations_max: int = 0


@dataclass
class WifiState:
    frames: int = 0  # 802.11 frames seen
    transmitters: Dict[str, Transmitter] = field(default_factory=dict)
    # (sender, receiver, subtype name, reason code) -> count
    disconnects: Dict[Tuple[str, str, str, int], int] = field(default_factory=dict)
    # (responder, client, subtype name, status code) -> count
    refusals: Dict[Tuple[str, str, str, int], int] = field(default_factory=dict)
    # Deauthentications per (sender, epoch second), for bursts.
    deauth_seconds: Dict[Tuple[str, int], int] = field(default_factory=dict)
    handshakes: Dict[Tuple[str, str], Handshake] = field(default_factory=dict)  # (AP, client)
    pending_roams: Dict[str, PendingRoam] = field(default_factory=dict)  # by client
    roams: Dict[str, List[Roam]] = field(default_factory=dict)  # by client
    unfinished_roams: Dict[str, int] = field(default_factory=dict)  # by client
    ft_auth: Dict[Tuple[str, str], float] = field(default_factory=dict)  # (client, AP) -> time
    bss: Dict[str, Bss] = field(default_factory=dict)  # by BSSID (beacon sender)
    truncated: bool = False


def _int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except ValueError:
        return None


def _true(value: Optional[str]) -> bool:
    return str(value).lower() in ("1", "true")


def _bump(table: dict, key, limit: int, state: WifiState) -> None:
    if key in table or len(table) < limit:
        table[key] = table.get(key, 0) + 1
    else:
        state.truncated = True


def _float(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


def _key_message(key_info: int, last: int) -> int:
    """Number (1-4) of a pairwise 4-way handshake message, 0 if it is not one."""
    if not key_info & KI_PAIRWISE or not key_info & (KI_ACK | KI_MIC):
        return 0
    if key_info & KI_ACK:
        return 3 if key_info & KI_MIC else 1
    if key_info & KI_SECURE or last == 3:
        return 4  # WPA1 clears Secure in M4: after an M3 it can only be M4
    return 2


def _track_handshake(state: WifiState, layers: dict, sender: str, receiver: str, ts: float) -> int:
    key_info = _int(fget(layers, "wlan_rsna_eapol.keydes.key_info"))
    if key_info is None:
        return 0
    from_ap = bool(key_info & KI_ACK)
    pair = (sender, receiver) if from_ap else (receiver, sender)
    hs = state.handshakes.get(pair)
    if hs is None:
        if len(state.handshakes) >= config.MAX_TRACKED_TALKERS:
            state.truncated = True
            return 0
        hs = state.handshakes[pair] = Handshake(first_ts=ts)
    msg = _key_message(key_info, hs.last)
    if not msg:
        return 0
    if msg == 1:
        if hs.last == 2:
            hs.failed_after_m2 += 1
        elif hs.last == 1:
            hs.unanswered_m1 += 1
    hs.messages[msg - 1] += 1
    hs.last = msg
    hs.last_ts = ts
    return msg


def _finish_roam(state: WifiState, client: str, ts: float) -> None:
    pending = state.pending_roams.pop(client)
    roams = state.roams.get(client)
    if roams is None:
        if len(state.roams) >= config.MAX_TRACKED_TALKERS:
            state.truncated = True
            return
        roams = state.roams[client] = []
    if len(roams) < MAX_ROAMS_PER_CLIENT:
        roams.append(Roam(pending.ap, round((ts - pending.start) * 1000.0, 1),
                          pending.fast, pending.full_eap))


def _drop_roam(state: WifiState, client: str) -> None:
    state.pending_roams.pop(client, None)
    if client in state.unfinished_roams or len(state.unfinished_roams) < config.MAX_TRACKED_TALKERS:
        state.unfinished_roams[client] = state.unfinished_roams.get(client, 0) + 1


def _expire_roam(state: WifiState, client: str, ts: float) -> Optional[PendingRoam]:
    pending = state.pending_roams.get(client)
    if pending is not None and ts - pending.start > config.WIFI_ROAM_TIMEOUT_S:
        _drop_roam(state, client)
        return None
    return pending


def _track_data(state: WifiState, layers: dict, chain: List[str], sender: str,
                receiver: str, subtype: Optional[int], ts: float) -> None:
    tx = state.transmitters.get(sender)
    if tx is None:
        if len(state.transmitters) >= config.MAX_TRACKED_TALKERS:
            state.truncated = True
            return
        tx = state.transmitters[sender] = Transmitter()
    tx.data_frames += 1
    if _true(fget(layers, "wlan.fc.retry")):
        tx.retries += 1
    signal = _int(fget(layers, "wlan_radio.signal_dbm"))
    if signal is not None and -120 <= signal <= 0:
        tx.signal_sum += signal
        tx.signal_frames += 1
        tx.signal_min = signal if tx.signal_min is None else min(tx.signal_min, signal)
    channel = _int(fget(layers, "wlan_radio.channel"))
    if channel is not None:
        tx.channel = channel
    if "eapol" in chain:
        msg = _track_handshake(state, layers, sender, receiver, ts)
        for client, ap in ((sender, receiver), (receiver, sender)):
            pending = _expire_roam(state, client, ts)
            if pending is None or pending.ap != ap:
                continue
            if _int(fget(layers, "eapol.type")) == EAPOL_EAP_PACKET:
                pending.full_eap = True
            elif msg == 4 and pending.reassociated_at is not None:
                _finish_roam(state, client, ts)
        return
    if subtype not in PLAIN_DATA:
        return
    rate = _float(fget(layers, "wlan_radio.data_rate"))
    if rate is not None and rate > 0 and (rate in tx.rates or len(tx.rates) < 64):
        tx.rates[rate] = tx.rates.get(rate, 0) + 1
    # The first data frame after reassociating ends the roam (open networks,
    # or a handshake the capture did not hear).
    pending = _expire_roam(state, sender, ts)
    if pending is not None and pending.ap == receiver and pending.reassociated_at is not None:
        _finish_roam(state, sender, ts)


def _track_beacon(state: WifiState, layers: dict, sender: str) -> None:
    bss = state.bss.get(sender)
    if bss is None:
        if len(state.bss) >= config.MAX_TRACKED_TALKERS:
            state.truncated = True
            return
        bss = state.bss[sender] = Bss()
    bss.beacons += 1
    channel = _int(fget(layers, "wlan_radio.channel"))
    if channel is not None:
        bss.channel = channel
    load = _int(fget(layers, "wlan.qbss.cu"))
    if load is not None and 0 <= load <= 255:
        bss.load_samples += 1
        bss.load_sum += load
        bss.load_max = max(bss.load_max, load)
        stations = _int(fget(layers, "wlan.qbss.scount"))
        if stations is not None:
            bss.stations_max = max(bss.stations_max, stations)


def _track_reassociation(state: WifiState, layers: dict, subtype: int, sender: str,
                         receiver: str, ts: float) -> None:
    if subtype == AUTH:
        if _int(fget(layers, "wlan.fixed.auth.alg")) == AUTH_FT and len(state.ft_auth) < config.MAX_TRACKED_TALKERS:
            state.ft_auth.setdefault((sender, receiver), ts)  # client -> AP, first frame
        return
    if subtype == REASSOC_REQ:
        if sender in state.pending_roams:
            _drop_roam(state, sender)  # tried again before finishing
        ft_ts = state.ft_auth.pop((sender, receiver), None)
        fast = ft_ts is not None and ts - ft_ts <= config.WIFI_ROAM_TIMEOUT_S
        if len(state.pending_roams) < config.MAX_TRACKED_TALKERS:
            state.pending_roams[sender] = PendingRoam(receiver, ft_ts if fast else ts, fast)
        return
    # Reassociation response: the AP is the sender.
    pending = _expire_roam(state, receiver, ts)
    if pending is None or pending.ap != sender:
        return
    if _int(fget(layers, "wlan.fixed.status_code")):
        _drop_roam(state, receiver)  # refused: reported by wifi_join_refused
        return
    pending.reassociated_at = ts
    if pending.fast:
        _finish_roam(state, receiver, ts)  # 802.11r: the keys come in the reassociation


def track(state: WifiState, layers: dict, chain: List[str], ts: float) -> None:
    if "wlan" not in chain:
        return
    state.frames += 1
    frame_type = _int(fget(layers, "wlan.fc.type"))
    subtype = _int(fget(layers, "wlan.fc.type_subtype"))
    sender = fget(layers, "wlan.ta") or fget(layers, "wlan.sa")
    receiver = fget(layers, "wlan.ra") or fget(layers, "wlan.da") or "?"
    if not sender:
        return  # ACK and CTS frames carry no transmitter address
    if frame_type == DATA:
        _track_data(state, layers, chain, sender, receiver, subtype, ts)
        return
    if frame_type != MGMT or subtype is None:
        return
    if subtype == BEACON:
        _track_beacon(state, layers, sender)
    elif subtype in (DEAUTH, DISASSOC):
        state.pending_roams.pop(receiver, None)  # the roam is over either way
        state.pending_roams.pop(sender, None)
        reason = _int(fget(layers, "wlan.fixed.reason_code"))
        if reason is None:
            return
        kind = "deauth" if subtype == DEAUTH else "disassoc"
        _bump(state.disconnects, (sender, receiver, kind, reason), config.MAX_TRACKED_TALKERS, state)
        if subtype == DEAUTH:
            _bump(state.deauth_seconds, (sender, int(ts)), config.MAX_TIME_SERIES_BUCKETS, state)
    elif subtype in (AUTH, REASSOC_REQ, REASSOC_RESP):
        _track_reassociation(state, layers, subtype, sender, receiver, ts)
    if subtype in (AUTH, ASSOC_RESP, REASSOC_RESP):
        status = _int(fget(layers, "wlan.fixed.status_code"))
        if not status:
            return  # 0 = success
        kind = {AUTH: "auth", ASSOC_RESP: "assoc", REASSOC_RESP: "reassoc"}[subtype]
        _bump(state.refusals, (sender, receiver, kind, status), config.MAX_TRACKED_TALKERS, state)
