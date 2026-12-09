"""Suspicious TLS server certificates (detectors/tls_certificates.py)."""
from __future__ import annotations

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import config
from app.agent.fields import check_fields, check_filter
from app.analysis.certs import CertInfo, name_matches, parse_certificate
from app.analysis.engine import CaptureState, TlsSessionState, analyze_pcap
from app.detectors import DETECTORS, tls_certificates
from app.tshark import find_tshark
from tests.pcap_builder import (ACK, MAC_A, MAC_B, PSH, SYN, tcp, tls_client_certificate,
                                tls_client_hello, tls_server_hello_certificate, write_pcap)

requires_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark no está instalado")

CAPTURE_TS = 1_700_000_000.0  # 2023-11-14
_DAY = datetime.timedelta(days=1)


def _name(cn, org=None):
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


def make_cert(cn, org=None, san=(), issuer=None, not_before=None, not_after=None):
    """DER certificate; self-signed unless ``issuer`` = (name, key)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = _name(cn, org)
    issuer_name, issuer_key = issuer if issuer else (subject, key)
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(not_before or datetime.datetime(2023, 1, 1))
               .not_valid_after(not_after or datetime.datetime(2024, 12, 31)))
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _cert(**kw):
    base = dict(fingerprint="ab" * 32, subject_cn="app.test", subject_o=None,
                issuer_cn="Test CA", issuer_o="Test", not_before=CAPTURE_TS - 86400,
                not_after=CAPTURE_TS + 86400, self_signed=False, san=["app.test"])
    base.update(kw)
    return CertInfo(**base)


def _state_with(cert, sni="app.test", ts=CAPTURE_TS, server="10.0.0.2"):
    state = CaptureState()
    state.tls_certs[cert.fingerprint] = cert
    state.tls_sessions[0] = TlsSessionState(stream_id=0, client="10.0.0.1", server=server,
                                            sni=sni, cert_fp=cert.fingerprint, cert_ts=ts)
    return state


class TestNameMatches:
    @pytest.mark.parametrize("host,san,expected", [
        ("app.test", ["app.test"], True),
        ("APP.test.", ["app.TEST"], True),
        ("a.app.test", ["*.app.test"], True),
        ("app.test", ["*.app.test"], False),       # wildcard needs one label
        ("x.a.app.test", ["*.app.test"], False),   # and only one
        ("other.test", ["app.test", "www.app.test"], False),
    ])
    def test_san(self, host, san, expected):
        assert name_matches(host, _cert(san=san)) is expected

    def test_common_name_only_counts_without_san(self):
        assert name_matches("cn.test", _cert(subject_cn="cn.test", san=[]))
        assert not name_matches("cn.test", _cert(subject_cn="cn.test", san=["app.test"]))


class TestParse:
    def test_self_signed_with_default_subject(self):
        der = make_cert("evil.test", "Internet Widgits Pty Ltd", san=["evil.test"])
        info = parse_certificate(der)
        assert info.self_signed and info.subject_o == "Internet Widgits Pty Ltd"
        assert info.san == ["evil.test"] and info.subject_cn == "evil.test"
        assert info.not_after == datetime.datetime(
            2024, 12, 31, tzinfo=datetime.timezone.utc).timestamp()

    def test_signed_by_a_ca_is_not_self_signed(self):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        der = make_cert("app.test", issuer=(_name("Test CA", "Test"), ca_key))
        info = parse_certificate(der)
        assert not info.self_signed and info.issuer_cn == "Test CA"

    def test_garbage_does_not_parse(self):
        assert parse_certificate(b"\x30\x03\x02\x01\x00") is None

    def test_control_characters_are_stripped(self):
        info = parse_certificate(make_cert("bad\x1b[31m.test"))
        assert info.subject_cn == "bad?[31m.test"


class TestDetector:
    def test_good_certificate_raises_nothing(self):
        assert tls_certificates.detect(_state_with(_cert())) == []

    def test_expired(self):
        cert = _cert(not_after=CAPTURE_TS - 30 * 86400)
        issue, = tls_certificates.detect(_state_with(cert))
        assert issue.type == "tls_suspicious_certificate" and issue.severity == "warning"
        assert issue.evidence["reasons"] == ["expired"]
        assert issue.evidence["stream_ids"] == [0]
        assert "2023-10-15" in issue.detail and "caducado" in issue.title

    def test_clock_skew_margin(self):
        cert = _cert(not_after=CAPTURE_TS - config.TLS_CERT_CLOCK_SKEW_S + 1)
        assert tls_certificates.detect(_state_with(cert)) == []

    def test_unset_clock_skips_validity_dates(self):
        cert = _cert(not_before=CAPTURE_TS)
        assert tls_certificates.detect(_state_with(cert, ts=10.0)) == []

    def test_not_yet_valid(self):
        issue, = tls_certificates.detect(_state_with(_cert(not_before=CAPTURE_TS + 7 * 86400)))
        assert issue.evidence["reasons"] == ["not_yet_valid"]

    def test_name_mismatch(self):
        issue, = tls_certificates.detect(_state_with(_cert(), sni="bank.test"))
        assert issue.evidence["reasons"] == ["name_mismatch"]
        assert "bank.test" in issue.detail and "app.test" in issue.detail

    def test_no_sni_no_mismatch(self):
        assert tls_certificates.detect(_state_with(_cert(), sni=None)) == []

    def test_self_signed_alone_is_info(self):
        issue, = tls_certificates.detect(_state_with(_cert(self_signed=True)))
        assert issue.severity == "info" and issue.evidence["reasons"] == ["self_signed"]

    def test_default_subject_and_self_signed_is_warning(self):
        cert = _cert(self_signed=True, subject_o="Internet Widgits Pty Ltd")
        issue, = tls_certificates.detect(_state_with(cert))
        assert issue.severity == "warning"
        assert issue.evidence["reasons"] == ["default_subject", "self_signed"]
        assert "Internet Widgits" in issue.detail_en

    def test_one_issue_per_server_and_certificate(self):
        cert = _cert(self_signed=True)
        state = _state_with(cert)
        state.tls_sessions[1] = TlsSessionState(stream_id=1, client="10.0.0.5", server="10.0.0.2",
                                                cert_fp=cert.fingerprint, cert_ts=CAPTURE_TS)
        issue, = tls_certificates.detect(state)
        assert issue.evidence["sessions"] == 2 and issue.evidence["stream_ids"] == [0, 1]

    def test_registered(self):
        assert tls_certificates in DETECTORS


def _session_packets(sport, sni, server_payload, t0, client_payload=None):
    client, server = "10.0.0.1", "10.0.0.2"

    def c2s(seg):
        return MAC_B + MAC_A + b"\x08\x00" + seg

    def s2c(seg):
        return MAC_A + MAC_B + b"\x08\x00" + seg

    hello = tls_client_hello(sni)
    pkts = [
        (t0, c2s(tcp(client, server, sport, 443, 100, 0, SYN))),
        (t0 + 0.01, s2c(tcp(server, client, 443, sport, 500, 101, SYN | ACK))),
        (t0 + 0.02, c2s(tcp(client, server, sport, 443, 101, 501, ACK))),
        (t0 + 0.03, c2s(tcp(client, server, sport, 443, 101, 501, PSH | ACK, payload=hello))),
        (t0 + 0.04, s2c(tcp(server, client, 443, sport, 501, 101 + len(hello), PSH | ACK,
                            payload=server_payload))),
    ]
    if client_payload:
        pkts.append((t0 + 0.05, c2s(tcp(client, server, sport, 443, 101 + len(hello),
                                        501 + len(server_payload), PSH | ACK,
                                        payload=client_payload))))
    return pkts


@requires_tshark
def test_capture_end_to_end(tmp_path):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (_name("Test CA", "Test"), ca_key)
    good = make_cert("good.test", san=["good.test"], issuer=ca)
    expired_default = make_cert("c2.test", "Internet Widgits Pty Ltd", san=["c2.test"],
                                not_after=datetime.datetime(2023, 6, 1))
    person = make_cert("Jane Employee", "Secret Org Name")

    pkts = (_session_packets(40001, "good.test", tls_server_hello_certificate(good),
                             CAPTURE_TS, client_payload=tls_client_certificate(person))
            + _session_packets(40002, "bank.test", tls_server_hello_certificate(expired_default),
                               CAPTURE_TS + 1))
    path = tmp_path / "certs.pcap"
    write_pcap(str(path), pkts)

    result = analyze_pcap(find_tshark(), str(path), "certs.pcap", path.stat().st_size)
    found = [i for i in result.issues if i.type == "tls_suspicious_certificate"]

    assert len(found) == 1
    issue = found[0]
    assert issue.evidence["reasons"] == ["expired", "name_mismatch", "default_subject",
                                         "self_signed"]
    assert issue.evidence["server_names"] == ["bank.test"]
    assert issue.evidence["dns_names"] == ["c2.test"]
    assert issue.evidence["not_after"] == "2023-06-01"
    # The client certificate (mutual TLS) names a person: it is never read.
    dumped = result.model_dump_json()
    assert "Jane Employee" not in dumped and "Secret Org Name" not in dumped


class TestAgentFields:
    def test_certificate_headers_are_allowed(self):
        assert check_fields(["x509af.notAfter", "x509af.utcTime", "x509ce.dNSName",
                             "x509af.serialNumber"], content_allowed=False) == []
        assert check_filter("x509ce.dNSName == \"a.test\"", False) is None

    def test_names_and_raw_certificates_need_content(self):
        sensitive = ["x509sat.uTF8String", "x509sat.printableString", "x509ce.rfc822Name",
                     "tls.handshake.certificate"]
        assert check_fields(sensitive, content_allowed=False) == sensitive
        assert check_fields(sensitive, content_allowed=True) == []
        assert check_filter("x509sat.uTF8String == \"x\"", False) is not None
        # Lengths and other handshake headers stay allowed.
        assert check_fields(["tls.handshake.certificate_length"], content_allowed=False) == []
