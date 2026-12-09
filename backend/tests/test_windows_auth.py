"""Windows logon failures: Kerberos KRB-ERROR, SMB2 SESSION_SETUP status and
LDAP bindResponse. Unit tests on the tracker and the detector, plus one
synthetic capture run through tshark to check the fields the engine reads."""
from __future__ import annotations

import struct

import pytest

from app.analysis import winauth as wa
from app.analysis.engine import CaptureState, analyze_pcap
from app.detectors import windows_auth
from app.tshark import find_tshark
from tests.pcap_builder import ACK, MAC_A, MAC_B, PSH, tcp, udp, write_pcap

DC = "10.0.0.10"
FILER = "10.0.0.20"


def _ek(**fields) -> dict:
    return {name.replace(".", "_"): value for name, value in fields.items()}


def _hash(value):
    return ("h-" + value) if value else None


def _track(state, chain, src, dst, **fields):
    wa.track(state, _ek(**fields), chain, src, dst, 1.0, _hash)


class TestTracker:
    def test_kerberos_reasons_and_ignored_codes(self):
        state = wa.WinAuthState()
        krb = ["eth", "ip", "udp", "kerberos"]
        _track(state, krb, DC, "10.0.0.5", **{"kerberos.msg_type": "30", "kerberos.error_code": "24",
                                              "kerberos.CNameString": "alice"})
        _track(state, krb, DC, "10.0.0.5", **{"kerberos.msg_type": "30", "kerberos.error_code": "25"})
        _track(state, krb, DC, "10.0.0.5", **{"kerberos.msg_type": "30", "kerberos.error_code": "37"})
        _track(state, krb, DC, "10.0.0.5", **{"kerberos.msg_type": "11"})
        entry = state.servers[DC]
        assert entry.reasons == {wa.BAD_PASSWORD: 1, wa.CLOCK_SKEW: 1}
        assert entry.users == {"h-alice"}
        assert entry.clients == {"10.0.0.5"}

    def test_smb2_status_only_on_session_setup(self):
        state = wa.WinAuthState()
        smb = ["eth", "ip", "tcp", "nbss", "smb2"]
        _track(state, smb, FILER, "10.0.0.5", **{"smb2.cmd": "1", "smb2.nt_status": "0xc0000234"})
        _track(state, smb, FILER, "10.0.0.5", **{"smb2.cmd": "1", "smb2.nt_status": "3221225581"})
        _track(state, smb, FILER, "10.0.0.5", **{"smb2.cmd": "1", "smb2.nt_status": "0xc0000016"})
        _track(state, smb, FILER, "10.0.0.5", **{"smb2.cmd": "3", "smb2.nt_status": "0xc0000022"})
        assert state.servers[FILER].reasons == {wa.LOCKED: 1, wa.LOGON_FAILURE: 1}

    def test_ldap_subcode_from_diagnostic_message(self):
        state = wa.WinAuthState()
        ldap = ["eth", "ip", "tcp", "ldap"]
        msg = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data %s, v4563"
        _track(state, ldap, DC, "10.0.0.5", **{"ldap.protocolOp": "1", "ldap.resultCode": "49",
                                               "ldap.errorMessage": msg % "532"})
        _track(state, ldap, DC, "10.0.0.5", **{"ldap.protocolOp": "1", "ldap.resultCode": "49"})
        _track(state, ldap, DC, "10.0.0.5", **{"ldap.protocolOp": "1", "ldap.resultCode": "8"})
        _track(state, ldap, DC, "10.0.0.5", **{"ldap.protocolOp": "1", "ldap.resultCode": "0"})
        assert state.servers[DC].reasons == {wa.PASSWORD_EXPIRED: 1, wa.BAD_PASSWORD: 1,
                                             wa.LDAP_SIGNING: 1}

    def test_ldap_result_from_info_column_when_field_missing(self):
        # tshark 4.6 reports the result as ldap.bindResponse.resultCode
        state = wa.WinAuthState()
        info = "bindResponse(1) invalidCredentials (80090308: LdapErr: DSID-0C09044E, data 775, v4563) "
        _track(state, ["eth", "ip", "tcp", "ldap"], DC, "10.0.0.5",
               **{"ldap.protocolOp": "1", "_ws.col.info": info, "ldap.errorMessage": info[36:]})
        _track(state, ["eth", "ip", "tcp", "ldap"], DC, "10.0.0.5",
               **{"ldap.protocolOp": "1", "_ws.col.info": "bindResponse(2) strongerAuthRequired"})
        assert state.servers[DC].reasons == {wa.LOCKED: 1, wa.LDAP_SIGNING: 1}

    def test_icmp_quotes_are_ignored(self):
        state = wa.WinAuthState()
        _track(state, ["eth", "ip", "icmp", "ip", "udp", "kerberos"], DC, "10.0.0.5",
               **{"kerberos.msg_type": "30", "kerberos.error_code": "24"})
        assert state.servers == {}


def _state_with(server, reasons, users=0, clients=1):
    state = CaptureState(first_ts=0.0, last_ts=10.0)
    entry = wa.WinAuthServer(reasons=dict(reasons), protocols={"Kerberos"},
                             clients={"10.0.1.%d" % i for i in range(clients)},
                             users={"u%d" % i for i in range(users)})
    state.winauth.servers[server] = entry
    return state


class TestDetector:
    def test_single_typo_is_not_reported(self):
        assert windows_auth.detect(_state_with(DC, {wa.BAD_PASSWORD: 1})) == []

    def test_repeated_bad_password(self):
        issues = windows_auth.detect(_state_with(DC, {wa.BAD_PASSWORD: 3}, users=1))
        assert [i.type for i in issues] == ["windows_logon_failure"]
        assert issues[0].severity == "warning"
        assert issues[0].evidence["reasons"] == {wa.BAD_PASSWORD: 3}
        assert "contraseña incorrecta (3)" in issues[0].detail
        assert "wrong password (3)" in issues[0].detail_en

    def test_locked_account_reported_from_first(self):
        issue = windows_auth.detect(_state_with(DC, {wa.LOCKED: 1}))[0]
        assert issue.type == "windows_logon_failure"
        assert "bloqueada" in issue.detail

    def test_many_users_is_critical(self):
        issue = windows_auth.detect(_state_with(DC, {wa.BAD_PASSWORD: 12}, users=10))[0]
        assert issue.severity == "critical"
        assert "spraying" in issue.detail

    def test_config_errors_split_from_account_errors(self):
        issues = windows_auth.detect(_state_with(DC, {wa.CLOCK_SKEW: 1, wa.ETYPE: 2, wa.LOCKED: 1}))
        kinds = {i.type: i for i in issues}
        assert set(kinds) == {"windows_logon_failure", "windows_auth_misconfig"}
        misconfig = kinds["windows_auth_misconfig"]
        assert misconfig.severity == "warning"
        assert misconfig.evidence["reasons"] == {wa.CLOCK_SKEW: 1, wa.ETYPE: 2}
        assert "w32tm" in misconfig.detail and "w32tm" in misconfig.detail_en

    def test_unknown_spn_alone_is_info_and_needs_a_few(self):
        assert windows_auth.detect(_state_with(DC, {wa.SPN_UNKNOWN: 2})) == []
        issue = windows_auth.detect(_state_with(DC, {wa.SPN_UNKNOWN: 3}))[0]
        assert issue.severity == "info"

    def test_evidence_has_no_user_names(self):
        issue = windows_auth.detect(_state_with(DC, {wa.BAD_PASSWORD: 5}, users=3))[0]
        assert issue.evidence["users"] == 3
        assert "u0" not in repr(issue.evidence)


# ---- end to end through tshark ------------------------------------------------
def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = b"\x81" + bytes([n])
    else:
        length = b"\x82" + struct.pack("!H", n)
    return bytes([tag]) + length + body


def _int(value: int) -> bytes:
    return _der(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def _principal(name_type: int, *names: str) -> bytes:
    return _der(0x30, _der(0xA0, _int(name_type))
                + _der(0xA1, _der(0x30, b"".join(_der(0x1B, n.encode()) for n in names))))


def krb_error(code: int, user: str) -> bytes:
    body = (_der(0xA0, _int(5)) + _der(0xA1, _int(30))
            + _der(0xA4, _der(0x18, b"20261209120000Z")) + _der(0xA5, _int(0))
            + _der(0xA6, _int(code))
            + _der(0xA7, _der(0x1B, b"CORP.LOCAL")) + _der(0xA8, _principal(1, user))
            + _der(0xA9, _der(0x1B, b"CORP.LOCAL")) + _der(0xAA, _principal(2, "krbtgt", "CORP.LOCAL")))
    return _der(0x7E, _der(0x30, body))


def ldap_bind_response(msg_id: int, result: int, message: str) -> bytes:
    op = _der(0x61, _der(0x0A, bytes([result])) + _der(0x04, b"") + _der(0x04, message.encode()))
    return _der(0x30, _int(msg_id) + op)


def smb2_session_setup_response(status: int) -> bytes:
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, status, 1, 1, 1, 0, 2, 0, 0,
                         0x1122334455667788, b"\x00" * 16)
    body = struct.pack("<HHHH", 9, 0, 72, 0) + b"\x00"
    payload = header + body
    return struct.pack("!I", len(payload)) + payload


def _packets():
    client = "10.0.0.5"
    up = lambda pkt: MAC_B + MAC_A + b"\x08\x00" + pkt
    down = lambda pkt: MAC_A + MAC_B + b"\x08\x00" + pkt
    p = []
    # Three wrong passwords and one clock skew from the domain controller (Kerberos)
    for i, t in enumerate((1.0, 1.5, 2.0)):
        p.append((t, down(udp(DC, client, 88, 50000 + i, krb_error(24, "alice")))))
    p.append((2.5, down(udp(DC, client, 88, 50010, krb_error(37, "alice")))))
    # LDAP bind refused: account locked out (AD sub-code 775)
    msg = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v4563"
    p.append((3.0, down(tcp(DC, client, 389, 51000, 1, 1, PSH | ACK,
                            payload=ldap_bind_response(1, 49, msg)))))
    # SMB2 SESSION_SETUP refused by the file server: account disabled
    p.append((4.0, down(tcp(FILER, client, 445, 52000, 1, 1, PSH | ACK,
                            payload=smb2_session_setup_response(0xC0000072)))))
    return p


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    path = tmp_path_factory.mktemp("winauth") / "winauth.pcap"
    write_pcap(str(path), _packets())
    return analyze_pcap(find_tshark(), str(path), "winauth.pcap", path.stat().st_size)


def _by_server(result, kind):
    return {i.evidence["server"]: i for i in result.issues if i.type == kind}


def test_e2e_domain_controller_failures(result):
    issue = _by_server(result, "windows_logon_failure")[DC]
    assert issue.evidence["reasons"] == {wa.BAD_PASSWORD: 3, wa.LOCKED: 1}
    assert issue.evidence["protocols"] == ["Kerberos", "LDAP"]
    assert issue.evidence["users"] == 1
    assert "alice" not in repr(result.model_dump())


def test_e2e_clock_skew(result):
    issue = _by_server(result, "windows_auth_misconfig")[DC]
    assert issue.evidence["reasons"] == {wa.CLOCK_SKEW: 1}


def test_e2e_smb2_disabled_account(result):
    issue = _by_server(result, "windows_logon_failure")[FILER]
    assert issue.evidence["reasons"] == {wa.DISABLED: 1}
    assert issue.evidence["protocols"] == ["SMB2"]
