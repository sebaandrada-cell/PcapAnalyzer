"""Wi-Fi network names never reach the AI without "allow packet content".

The SSID element (wlan.ssid) is content, but Wireshark repeats it in the Info
column of beacons, probe requests and responses and (re)association requests
(", SSID=...") and, for mesh networks, the mesh ID (", MESHID=..."). With the
switch off that copy is hidden too; a wildcard probe, which names no network,
stays readable."""
from __future__ import annotations

import json
import struct

import pytest

from app.agent.fields import HIDDEN_WLAN_NAME, check_fields, check_filter, hide_wlan_names
from app.agent.tools import ToolContext, capture_overview, filter_packets, statistics
from app.analysis import analyze_pcap
from app.sessions import SessionStore
from app.tshark import find_tshark
from tests.pcap_builder import LINKTYPE_RADIOTAP, MAC_BCAST, radiotap, wlan_header, write_pcap

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

AP, CLIENT = bytes.fromhex("0200000000a1"), bytes.fromhex("0200000000c1")
RATES = b"\x01\x04\x82\x84\x8b\x96"
FIXED = struct.pack("<QHH", 0, 100, 0x0431)  # timestamp, beacon interval, capabilities
# One name per frame kind; the beacon's also tries to break out of the Info
# line (comma, fake MESHID, "|" which tshark uses to join occurrences).
NAMES = ("Corp|Office, MESHID=x", "HomeNet42", "RespNet7", "AssocNet9", "ReassocNet3", "MeshNet5")


def _element(tag: int, value: bytes) -> bytes:
    return struct.pack("BB", tag, len(value)) + value


def _mgmt(subtype: int, dst: bytes, src: bytes, bssid: bytes, body: bytes) -> bytes:
    return radiotap(-60) + wlan_header(subtype, 0, dst, src, bssid) + body


def _packets():
    assoc = struct.pack("<HH", 0x0431, 10)  # capabilities, listen interval
    names = [n.encode() for n in NAMES]
    return [
        (1.0, _mgmt(0x08, MAC_BCAST, AP, AP, FIXED + _element(0, names[0]) + RATES)),            # beacon
        (1.1, _mgmt(0x04, MAC_BCAST, CLIENT, MAC_BCAST, _element(0, names[1]) + RATES)),        # probe request
        (1.2, _mgmt(0x04, MAC_BCAST, CLIENT, MAC_BCAST, _element(0, b"") + RATES)),             # wildcard probe
        (1.3, _mgmt(0x05, CLIENT, AP, AP, FIXED + _element(0, names[2]) + RATES)),               # probe response
        (1.4, _mgmt(0x00, AP, CLIENT, AP, assoc + _element(0, names[3]) + RATES)),               # association
        (1.5, _mgmt(0x02, AP, CLIENT, AP, assoc + AP + _element(0, names[4]) + RATES)),          # reassociation
        (1.6, _mgmt(0x08, MAC_BCAST, AP, AP, FIXED + _element(0, b"") + _element(114, names[5]) + RATES)),  # mesh
    ]


@pytest.fixture
def ctx(tmp_path):
    pcap = tmp_path / "wifi-names.pcap"
    write_pcap(str(pcap), _packets(), LINKTYPE_RADIOTAP)
    analysis = analyze_pcap(tshark_path=TSHARK, pcap_path=str(pcap),
                            original_filename="wifi-names.pcap", size_bytes=pcap.stat().st_size)
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(pcap), "wifi-names.pcap", analysis)
    with store.decrypted_pcap(session) as path:
        yield ToolContext(session=session, pcap_path=path, tshark_path=TSHARK)


def _leaks(text: str):
    # "Corp" and "Office" are checked apart: the "|" may split the name.
    words = ("Corp", "Office", "HomeNet42", "RespNet7", "AssocNet9", "ReassocNet3", "MeshNet5")
    return [w for w in words if w in text]


def test_hide_wlan_names():
    hidden = HIDDEN_WLAN_NAME
    assert hide_wlan_names('Beacon frame, SN=1, FN=0, Flags=........, BI=100, SSID="Home"') == (
        "Beacon frame, SN=1, FN=0, Flags=........, BI=100, SSID=" + hidden)
    # Older tshark versions print the name without quotes.
    assert hide_wlan_names("Probe Request, SN=2, SSID=Home, Net") == "Probe Request, SN=2, SSID=" + hidden
    assert hide_wlan_names("Probe Request, SN=2, SSID=Wildcard (Broadcast)") == (
        "Probe Request, SN=2, SSID=Wildcard (Broadcast)")
    assert hide_wlan_names("Beacon frame, SSID=Wildcard (Broadcast), MESHID=Mesh") == (
        "Beacon frame, SSID=Wildcard (Broadcast), MESHID=" + hidden)
    # A name that only starts like the wildcard is a name.
    assert hide_wlan_names("Beacon frame, SSID=Wildcard (Broadcast)Lab") == "Beacon frame, SSID=" + hidden
    assert hide_wlan_names("Beacon frame, MESHID=Mesh") == "Beacon frame, MESHID=" + hidden
    # BSSID is an address, not a name; other Info lines are untouched.
    assert hide_wlan_names("BSSID=02:00:00:00:00:a1") == "BSSID=02:00:00:00:00:a1"
    assert hide_wlan_names("Standard query 0x1 A example.com") == "Standard query 0x1 A example.com"


def test_ssid_fields_and_filters_need_the_content_switch():
    raw = ["wlan.ssid", "wlan.mesh.id", "wlan.tag", "wlan.tag.data", "wlan.tag.vendor.data", "wlan.tagged.all"]
    # "wlan.tag..." used to slip through as a prefix of the allowed "wlan.ta".
    assert check_fields(raw, False) == raw
    assert check_fields(["wlan.ta", "wlan.ra", "wlan.sa", "wlan.da", "wlan.bssid", "wlan.fc.retry"], False) == []
    assert check_filter("wlan.tag.data == 48:6f:6d:65", False)
    assert check_filter('wlan.ssid == "Home"', False)
    assert check_filter('_ws.col.info contains "Home"', False)
    assert check_filter("wlan", False) is None


@needs_tshark
def test_info_column_hides_wifi_names_without_the_switch(ctx):
    result = filter_packets(ctx, "wlan", ["_ws.col.info"])
    infos = [row["_ws.col.info"] for row in result.content["rows"]]
    assert len(infos) == 7
    assert _leaks(json.dumps(result.content)) == []
    assert all(HIDDEN_WLAN_NAME in i for n, i in enumerate(infos) if n != 2)
    assert infos[2].endswith("SSID=Wildcard (Broadcast)")
    # The rest of the line still helps troubleshooting.
    assert infos[0].startswith("Beacon frame") and infos[1].startswith("Probe Request")
    assert infos[4].startswith("Association Request") and infos[5].startswith("Reassociation Request")


@needs_tshark
def test_info_column_shows_wifi_names_with_the_switch(ctx):
    ctx.session.content_allowed = True
    text = json.dumps(filter_packets(ctx, "wlan", ["_ws.col.info"]).content)
    assert "HomeNet42" in text and "MeshNet5" in text


@needs_tshark
def test_overview_and_expert_info_carry_no_wifi_names(ctx):
    assert _leaks(json.dumps(capture_overview(ctx).content)) == []
    assert _leaks(json.dumps(statistics(ctx, "expert").content)) == []
