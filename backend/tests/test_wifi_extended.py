"""Wi-Fi 4-way handshakes, roaming and airtime on
``pcap_builder.build_wifi_more_packets`` (described there). Thresholds are
provisional; see config WIFI_*."""
from __future__ import annotations

import json

import pytest

from app import config
from app.analysis import analyze_pcap
from app.analysis.wifi import KI_ACK, KI_MIC, KI_PAIRWISE, _key_message
from app.tshark import find_tshark
from tests.pcap_builder import (
    KEY_M1, KEY_M2, KEY_M3, KEY_M4, LINKTYPE_RADIOTAP, MIC, NONCE, SSID,
    build_wifi_more_packets, write_pcap,
)

TSHARK = find_tshark()
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

AP, AP2 = "02:00:00:00:00:a1", "02:00:00:00:00:a3"
WRONG_PSK, ROAMING = "02:00:00:00:00:c4", "02:00:00:00:00:c5"
SLOW, FAST = "02:00:00:00:00:c6", "02:00:00:00:00:c7"


def _analyze(tmp_path):
    path = tmp_path / "wifi-more.pcap"
    write_pcap(str(path), build_wifi_more_packets(), LINKTYPE_RADIOTAP)
    return analyze_pcap(TSHARK, str(path), "wifi-more.pcap", path.stat().st_size)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return _analyze(tmp_path_factory.mktemp("wifi-more"))


def _issues(result, kind):
    return [i for i in result.issues if i.type == kind]


def test_key_message_numbers():
    last = 0
    for info, expected in ((KEY_M1, 1), (KEY_M2, 2), (KEY_M3, 3), (KEY_M4, 4)):
        assert _key_message(info, last) == expected
        last = expected
    # WPA1 leaves Secure clear in message 4: right after message 3 it is M4.
    wpa1_m4 = KI_PAIRWISE | KI_MIC | 0x0001
    assert _key_message(wpa1_m4, 3) == 4 and _key_message(wpa1_m4, 1) == 2
    assert _key_message(KI_ACK | KI_MIC, 0) == 0  # group key handshake


def test_wrong_passphrase(result):
    (issue,) = _issues(result, "wifi_handshake_failure")  # the roaming client's handshakes complete
    assert issue.evidence["access_point"] == AP and issue.evidence["client"] == WRONG_PSK
    assert issue.evidence["failed_after_message_2"] == 4 and issue.evidence["completed"] == 0
    assert issue.severity == "warning"
    assert "contraseña" in issue.detail and "passphrase" in issue.detail_en


def test_slow_roaming_with_full_8021x(result):
    (issue,) = _issues(result, "wifi_slow_roaming")
    ev = issue.evidence
    assert ev["client"] == ROAMING and ev["roams"] == 2 and ev["slow_roams"] == 1
    assert ev["max_ms"] == 400.0 and ev["full_8021x_roams"] == 1 and ev["fast_transition_roams"] == 1
    assert ev["to_access_points"] == [AP2]
    assert issue.severity == "warning"
    assert "802.11r" in issue.detail and "802.11r" in issue.detail_en


def test_low_data_rate_only_for_slow_client(result):
    (issue,) = _issues(result, "wifi_low_data_rate")
    assert issue.evidence["transmitter"] == SLOW
    assert issue.evidence["median_mbps"] == 1.0 and issue.evidence["legacy_b_frames"] == 150


def test_busy_channel_from_qbss_load(result):
    (issue,) = _issues(result, "wifi_channel_busy")
    ev = issue.evidence
    assert ev["bssid"] == AP and ev["channel"] == 6
    assert ev["avg_utilisation_pct"] == 78.4 and ev["stations_max"] == 12
    assert ev["other_aps_same_channel"] == 1  # the neighbour on channel 6, not AP2 on 11
    assert issue.severity == "warning"


def test_thresholds_are_configurable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "WIFI_HANDSHAKE_FAIL_MIN", 5)
    monkeypatch.setattr(config, "WIFI_ROAM_SLOW_MS", 500.0)
    monkeypatch.setattr(config, "WIFI_LOW_RATE_MBPS", 1.0)
    monkeypatch.setattr(config, "WIFI_CHANNEL_BUSY_WARN_PCT", 90.0)
    result = _analyze(tmp_path)
    for kind in ("wifi_handshake_failure", "wifi_slow_roaming", "wifi_low_data_rate", "wifi_channel_busy"):
        assert not _issues(result, kind), kind


def test_roam_timeout_drops_unfinished_roams(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "WIFI_ROAM_TIMEOUT_S", 0.1)  # the slow roam never "finishes"
    result = _analyze(tmp_path)
    assert not _issues(result, "wifi_slow_roaming")


def test_no_ssid_nonce_or_mic_in_findings(result):
    text = json.dumps([i.model_dump() for i in result.issues])
    assert SSID.decode() not in text
    for secret in (NONCE, MIC):
        assert secret.hex() not in text and secret.hex(":") not in text


def test_ai_cannot_ask_for_handshake_secrets():
    from app.agent.fields import check_fields
    assert check_fields(["wlan_rsna_eapol.keydes.msgnr", "wlan_rsna_eapol.keydes.key_info",
                         "wlan.qbss.cu", "wlan.fixed.auth.alg"], False) == []
    secrets = ["wlan_rsna_eapol.keydes.nonce", "wlan_rsna_eapol.keydes.mic",
               "wlan_rsna_eapol.keydes.data", "wlan.ssid"]
    assert check_fields(secrets, False) == secrets
