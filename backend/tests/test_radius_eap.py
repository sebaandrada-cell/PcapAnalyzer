"""RADIUS / EAP / 802.1X: tracking (analysis/auth.py) and detectors
(detectors/radius_problems.py, detectors/eap_problems.py)."""
from __future__ import annotations

import json

import pytest

from app import config
from app.analysis.auth import AuthState, EapNak, EapolSession, RadiusTxn, track
from app.analysis.engine import analyze_pcap
from app.detectors import eap_problems, radius_problems
from app.tshark import find_tshark
from tests.pcap_builder import build_radius_packets, write_pcap
from tests.test_detectors import _state

requires_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark no está instalado")

NAS, RAD = "10.2.0.10", "10.2.0.20"
# Everything in the fixture that names a person or a device owner.
PERSONAL = ["alice", "bob", "carol", "dave", "erin", "frank", "02-00-00-00-00-0"]


def _by_type(issues):
    return {issue.type: issue for issue in issues}


def _radius_layers(code, rid, src, dst, sport, dport, auth="aa", user=None, **extra):
    layers = {"radius_code": [str(code)], "radius_id": [str(rid)], "radius_authenticator": [auth],
              "udp_srcport": [str(sport)], "udp_dstport": [str(dport)]}
    if user:
        layers["radius_User_Name"] = [user]
    for name, value in extra.items():
        layers[name] = [str(value)]
    return layers


def _req(auth_state, ts, rid, user="u1", auth="aa", server=RAD, **extra):
    track(auth_state, _radius_layers(1, rid, NAS, server, 50000, 1812, auth, user, **extra),
          ["eth", "ip", "udp", "radius"], NAS, server, ts)


def _rsp(auth_state, ts, rid, code, server=RAD, **extra):
    track(auth_state, _radius_layers(code, rid, server, NAS, 1812, 50000, **extra),
          ["eth", "ip", "udp", "radius"], server, NAS, ts)


def _txn(code=1, response=None, user="h1", copies=1, first=0.0, answered_at=None,
         server=RAD, **kw):
    return RadiusTxn(client=NAS, server=server, server_port=1812, code=code, first_ts=first,
                     copies=copies, response_code=response,
                     response_ts=answered_at if answered_at is not None else (first + 0.02 if response else None),
                     user=user, **kw)


class TestTracking:
    def test_retransmission_is_counted_on_the_same_request(self):
        auth = AuthState()
        _req(auth, 0.0, 7)
        _req(auth, 3.0, 7)          # same id, same authenticator
        _rsp(auth, 3.2, 7, 2)

        assert len(auth.radius) == 1
        txn = auth.radius[0]
        assert txn.copies == 2 and txn.response_code == 2
        assert txn.response_ts - txn.first_ts == pytest.approx(3.2)

    def test_new_authenticator_under_the_same_id_is_a_new_request(self):
        auth = AuthState()
        _req(auth, 0.0, 7, auth="aa")
        _req(auth, 1.0, 7, auth="bb")
        _rsp(auth, 1.01, 7, 3)

        assert [(t.copies, t.response_code) for t in auth.radius] == [(1, None), (1, 3)]

    def test_user_names_are_never_stored_in_clear(self):
        auth = AuthState()
        _req(auth, 0.0, 1, user="alice", radius_Calling_Station_Id="02-00-00-00-00-99")

        stored = repr(auth.radius)
        assert "alice" not in stored and "02-00-00-00-00-99" not in stored
        assert auth.radius[0].user == auth.pseudonym("alice")
        # A fresh analysis uses a fresh key: hashes cannot be compared across captures.
        assert AuthState().pseudonym("alice") != auth.pseudonym("alice")

    def test_icmp_quotes_of_radius_are_ignored(self):
        auth = AuthState()
        track(auth, _radius_layers(1, 1, NAS, RAD, 50000, 1812), ["eth", "ip", "icmp", "ip", "udp", "radius"],
              RAD, NAS, 0.0)

        assert auth.radius == []

    def test_reject_records_the_eap_method_of_the_conversation(self):
        auth = AuthState()
        _req(auth, 0.0, 1, user="bob", eap_code=2, eap_type=1)
        _rsp(auth, 0.01, 1, 11, eap_code=1, eap_type=25)          # server proposes PEAP
        _req(auth, 0.02, 2, user="bob", eap_code=2, eap_type=3, eap_desired_type=13)  # Nak: wants EAP-TLS
        _rsp(auth, 0.03, 2, 3, eap_code=4)

        assert auth.radius[-1].eap_method == 25
        assert [(n.transport, n.proposed, n.desired) for n in auth.naks] == [("radius", 25, 13)]

    def test_capture_limit_marks_the_section_truncated(self, monkeypatch):
        monkeypatch.setattr(config, "MAX_RADIUS_TRANSACTIONS", 1)
        auth = AuthState()
        _req(auth, 0.0, 1)
        _req(auth, 0.1, 2)

        assert len(auth.radius) == 1 and auth.truncated


class TestRadiusDetector:
    def test_rejects_from_one_user_point_to_the_client(self):
        auth = AuthState(radius=[_txn(response=3, user="h1"), _txn(response=3, user="h1"),
                                 _txn(response=2, user="h2")])
        issue = _by_type(radius_problems.detect(_state(auth=auth)))["radius_access_reject"]

        assert issue.severity == "warning"  # fewer than RADIUS_REJECT_CRIT_MIN answers
        assert issue.evidence == {"server": RAD, "nas": [NAS], "count": 2, "answers": 3,
                                  "reject_pct": 66.7, "users": 1, "eap_methods": {}}
        assert "Un solo usuario" in issue.detail and "A single user" in issue.detail_en

    def test_mostly_rejected_server_is_critical(self):
        txns = [_txn(response=3, user="h%d" % n) for n in range(4)] + [_txn(response=2)]
        issue = _by_type(radius_problems.detect(_state(auth=AuthState(radius=txns))))["radius_access_reject"]

        assert issue.severity == "critical" and issue.evidence["users"] == 4
        assert "Varios usuarios" in issue.detail

    def test_challenges_and_accepts_raise_nothing(self):
        txns = [_txn(response=11), _txn(response=2), _txn(code=4, response=5)]

        assert radius_problems.detect(_state(auth=AuthState(radius=txns))) == []

    def test_one_lost_request_is_not_a_dead_server(self):
        assert radius_problems.detect(_state(auth=AuthState(radius=[_txn()]))) == []

        issue = _by_type(radius_problems.detect(_state(auth=AuthState(
            radius=[_txn(copies=config.RADIUS_NO_RESPONSE_MIN)]))))["radius_no_response"]
        assert issue.evidence["answered"] == 0 and "secreto compartido" in issue.detail
        assert issue.evidence["without_message_authenticator"] == 1  # PAP request without it
        assert "CVE-2024-3596" in issue.detail_en

    def test_partially_answering_server(self):
        txns = [_txn(copies=3), _txn(response=2, message_authenticator=True)]
        issue = _by_type(radius_problems.detect(_state(auth=AuthState(radius=txns))))["radius_no_response"]

        assert issue.evidence["answered"] == 1 and "saturado" in issue.detail

    def test_slow_and_retried_answers(self):
        txns = [_txn(response=2, answered_at=1.5), _txn(response=2, copies=2, answered_at=0.3),
                _txn(response=2)]
        issue = _by_type(radius_problems.detect(_state(auth=AuthState(radius=txns))))["radius_slow"]

        assert issue.evidence == {"server": RAD, "count": 2, "retried": 1, "max_ms": 1500.0,
                                  "threshold_ms": config.RADIUS_SLOW_THRESHOLD_S * 1000}

    def test_coa_nak_names_the_error_cause(self):
        txn = RadiusTxn(client=RAD, server=NAS, server_port=3799, code=43, first_ts=0.0,
                        response_code=45, response_ts=0.01, error_cause=503)
        issue = _by_type(radius_problems.detect(_state(auth=AuthState(radius=[txn]))))["radius_coa_nak"]

        assert issue.evidence == {"nas": NAS, "servers": [RAD], "count": 1,
                                  "error_causes": {"Session Context Not Found": 1}}


class TestEapDetector:
    def test_nak_seen_on_both_links_is_counted_once(self):
        naks = [EapNak("radius", 25, 13), EapNak("eapol", 25, 13), EapNak("radius", 25, 13)]
        issue = _by_type(eap_problems.detect(_state(auth=AuthState(naks=naks))))["eap_method_rejected"]

        assert issue.evidence == {"count": 2, "proposed": ["PEAP"], "desired": ["EAP-TLS"],
                                  "seen_on": "radius"}

    def test_silent_supplicant_is_info_and_needs_several_requests(self):
        few = EapolSession("aa:aa", "sw", identity_requests=config.EAPOL_SILENT_MIN_REQUESTS - 1)
        many = EapolSession("bb:bb", "sw", identity_requests=config.EAPOL_SILENT_MIN_REQUESTS)
        issues = eap_problems.detect(_state(auth=AuthState(eapol={"aa:aa": few, "bb:bb": many})))

        assert [(i.type, i.severity, i.evidence["supplicants"]) for i in issues] == [
            ("eapol_supplicant_silent", "info", ["bb:bb"])]

    def test_answered_start_is_not_reported(self):
        answered = EapolSession("aa:aa", "sw", starts=3, identity_requests=1, responses=1, successes=1)

        assert eap_problems.detect(_state(auth=AuthState(eapol={"aa:aa": answered}))) == []


@requires_tshark
def test_fixture_raises_every_radius_and_eap_finding(tmp_path):
    path = tmp_path / "radius.pcap"
    write_pcap(str(path), build_radius_packets())

    result = analyze_pcap(find_tshark(), str(path), "radius.pcap", path.stat().st_size)
    issues = _by_type(result.issues)

    assert set(issues) >= {
        "radius_access_reject", "radius_no_response", "radius_slow", "radius_coa_nak",
        "eap_method_rejected", "eap_failure", "eapol_supplicant_silent", "eapol_start_unanswered",
    }
    reject = issues["radius_access_reject"].evidence
    assert (reject["count"], reject["answers"], reject["users"]) == (3, 5, 2)
    assert reject["eap_methods"] == {"PEAP": 3}
    assert issues["radius_no_response"].evidence["server"] == "10.2.0.21"
    assert issues["radius_no_response"].evidence["copies"] == 3
    assert issues["radius_slow"].evidence["max_ms"] == 3500.0
    assert issues["eap_method_rejected"].evidence["desired"] == ["EAP-TLS"]
    assert issues["eap_failure"].evidence["supplicants"] == ["02:00:00:00:00:33"]
    assert issues["eapol_start_unanswered"].evidence["supplicants"] == ["02:00:00:00:00:32"]
    assert issues["eapol_supplicant_silent"].evidence["supplicants"] == ["02:00:00:00:00:31"]
    assert "RADIUS" in {row.protocol for row in result.service_response_times}


@requires_tshark
def test_no_user_name_or_station_id_leaves_the_analysis(tmp_path):
    """The result is what the UI, the PDF and the AI summary are built from."""
    path = tmp_path / "radius.pcap"
    write_pcap(str(path), build_radius_packets())

    dumped = analyze_pcap(find_tshark(), str(path), "radius.pcap", path.stat().st_size).model_dump_json()

    leaked = [value for value in PERSONAL if value in dumped]
    assert leaked == []
    assert json.loads(dumped)["issues"]  # the findings themselves are there


def test_demo_next_steps_cover_radius_and_eap_in_both_languages():
    from app.llm.demo import _NEXT_STEP_BY_TYPE, _NEXT_STEP_BY_TYPE_EN

    new = {"radius_access_reject", "radius_no_response", "radius_slow", "radius_coa_nak",
           "eap_method_rejected", "eap_failure", "eapol_supplicant_silent", "eapol_start_unanswered"}
    assert new <= set(_NEXT_STEP_BY_TYPE) and new <= set(_NEXT_STEP_BY_TYPE_EN)


def test_one_way_capture_downgrades_radius_no_response():
    from app.analysis.quality import NO_RESPONSE_TYPES

    assert {"radius_no_response", "eapol_start_unanswered"} <= NO_RESPONSE_TYPES
