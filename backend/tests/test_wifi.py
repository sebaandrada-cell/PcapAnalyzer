"""Wi-Fi in monitor mode: retries, weak signal, disconnections, refused
associations and deauth floods, on ``pcap_builder.build_wifi_packets``
(described there). Thresholds are provisional; see config WIFI_*."""
from __future__ import annotations

import json

import pytest

from app import config
from app.analysis import analyze_pcap
from app.tshark import find_tshark
from tests.pcap_builder import LINKTYPE_RADIOTAP, build_wifi_packets, write_pcap

TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

AP, ROGUE = "02:00:00:00:00:a1", "02:00:00:00:00:a2"
GOOD, FAR, REFUSED = "02:00:00:00:00:c1", "02:00:00:00:00:c2", "02:00:00:00:00:c3"


def _analyze(tmp_path):
    path = tmp_path / "wifi.pcap"
    write_pcap(str(path), build_wifi_packets(), LINKTYPE_RADIOTAP)
    return analyze_pcap(TSHARK, str(path), "wifi.pcap", path.stat().st_size)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return _analyze(tmp_path_factory.mktemp("wifi"))


def _issues(result, kind):
    return [i for i in result.issues if i.type == kind]


def test_retries_only_for_the_far_client(result):
    (issue,) = _issues(result, "wifi_retries")
    assert issue.evidence["transmitter"] == FAR
    assert issue.evidence["retry_pct"] == 30.0 and issue.evidence["channel"] == 6
    assert issue.severity == "critical"


def test_weak_signal(result):
    (issue,) = _issues(result, "wifi_weak_signal")
    assert issue.evidence["transmitter"] == FAR
    assert issue.evidence["avg_dbm"] == -82.0
    assert issue.severity == "critical"


def test_disconnect_reasons(result):
    (issue,) = _issues(result, "wifi_disconnects")  # the flood sender is reported once, as a flood
    assert issue.evidence["sender"] == AP
    assert issue.evidence["by_reason"] == {"15": 3}
    assert issue.severity == "warning"  # reason 15 points to the key
    assert "WPA" in issue.detail and "WPA" in issue.detail_en


def test_client_leaving_is_not_a_finding(result):
    assert all(i.evidence.get("sender") != GOOD for i in result.issues)


def test_refused_association(result):
    (issue,) = _issues(result, "wifi_join_refused")
    assert issue.evidence["responder"] == AP
    assert issue.evidence["clients"] == [REFUSED]
    assert issue.evidence["by_status"] == [{"frame": "assoc", "status": 17, "count": 2}]
    assert "lleno" in issue.detail


def test_deauth_flood(result):
    (issue,) = _issues(result, "wifi_deauth_flood")
    assert issue.evidence["sender"] == ROGUE
    assert issue.evidence["peak_per_second"] >= config.WIFI_DEAUTH_FLOOD_PER_S
    assert issue.severity == "critical"


def test_thresholds_are_configurable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "WIFI_RETRY_WARN_PCT", 40.0)
    monkeypatch.setattr(config, "WIFI_SIGNAL_WARN_DBM", -90.0)
    monkeypatch.setattr(config, "WIFI_DEAUTH_FLOOD_PER_S", 1000)
    result = _analyze(tmp_path)
    assert not _issues(result, "wifi_retries")
    assert not _issues(result, "wifi_weak_signal")
    assert not _issues(result, "wifi_deauth_flood")
    # Without the flood, the rogue sender's deauths are plain disconnections.
    assert {i.evidence["sender"] for i in _issues(result, "wifi_disconnects")} == {AP, ROGUE}


def test_no_wifi_findings_on_ethernet(sample_pcap):
    result = analyze_pcap(TSHARK, str(sample_pcap), "sample.pcap", sample_pcap.stat().st_size)
    assert not [i for i in result.issues if i.type.startswith("wifi_")]


def test_no_ssid_or_payload_in_findings(result):
    text = json.dumps([i.model_dump() for i in result.issues])
    assert "xxxxxxxx" not in text  # the data frames' UDP payload
