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

Only MAC addresses (the same identifiers the ARP findings already show),
channels and counters are kept. SSIDs and frame bodies are not read.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import config
from ..tshark import field as fget

DATA = 2
MGMT = 0
# type_subtype values (type << 4 | subtype) of the management frames used.
ASSOC_RESP, REASSOC_RESP, DISASSOC, AUTH, DEAUTH = 0x01, 0x03, 0x0A, 0x0B, 0x0C


@dataclass
class Transmitter:
    data_frames: int = 0
    retries: int = 0
    signal_sum: float = 0.0
    signal_frames: int = 0
    signal_min: Optional[int] = None
    channel: Optional[int] = None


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
        return
    if frame_type != MGMT or subtype is None:
        return
    if subtype in (DEAUTH, DISASSOC):
        reason = _int(fget(layers, "wlan.fixed.reason_code"))
        if reason is None:
            return
        kind = "deauth" if subtype == DEAUTH else "disassoc"
        _bump(state.disconnects, (sender, receiver, kind, reason), config.MAX_TRACKED_TALKERS, state)
        if subtype == DEAUTH:
            _bump(state.deauth_seconds, (sender, int(ts)), config.MAX_TIME_SERIES_BUCKETS, state)
    elif subtype in (AUTH, ASSOC_RESP, REASSOC_RESP):
        status = _int(fget(layers, "wlan.fixed.status_code"))
        if not status:
            return  # 0 = success
        kind = {AUTH: "auth", ASSOC_RESP: "assoc", REASSOC_RESP: "reassoc"}[subtype]
        _bump(state.refusals, (sender, receiver, kind, status), config.MAX_TRACKED_TALKERS, state)
