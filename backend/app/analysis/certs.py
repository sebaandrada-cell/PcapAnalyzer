"""Header fields of the certificate a TLS server presents (TLS 1.2 and older).

tshark exports the raw DER of each certificate (``tls.handshake.certificate``)
in chain order; its flat ``x509*`` fields cannot be told apart once a chain
holds several certificates, so the leaf is parsed here with ``cryptography``.
Only the server's own certificate is read: a client certificate names a
person or a device and is never kept. TLS 1.3 encrypts the certificate, so
those sessions carry none.
"""
from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

MAX_SAN_NAMES = 20


@dataclass
class CertInfo:
    fingerprint: str  # sha256 of the DER, hex
    subject_cn: Optional[str]
    subject_o: Optional[str]
    issuer_cn: Optional[str]
    issuer_o: Optional[str]
    not_before: Optional[float]  # epoch seconds
    not_after: Optional[float]
    self_signed: bool
    san: List[str] = field(default_factory=list)


def _clean(value: Optional[str], max_len: int = 128) -> Optional[str]:
    """Certificate strings are untrusted: strip control characters."""
    if value is None:
        return None
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))[:max_len]


def _attr(name: x509.Name, oid) -> Optional[str]:
    try:
        values = name.get_attributes_for_oid(oid)
    except ValueError:
        return None
    return _clean(values[0].value) if values else None


def _epoch(cert: x509.Certificate, attr: str) -> Optional[float]:
    try:
        value = getattr(cert, attr + "_utc", None)  # cryptography >= 42
        if value is None:
            value = getattr(cert, attr).replace(tzinfo=datetime.timezone.utc)
        return value.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def der_from_field(value: str) -> Optional[bytes]:
    """Bytes of one ``tls.handshake.certificate`` value (hex, colons optional)."""
    try:
        return bytes.fromhex(value.replace(":", ""))
    except ValueError:
        return None


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def parse_certificate(der: bytes) -> Optional[CertInfo]:
    """Header fields of a DER certificate, or None when it does not parse."""
    try:
        cert = x509.load_der_x509_certificate(der)
        subject, issuer = cert.subject, cert.issuer
    except ValueError:
        return None
    san: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = [n for n in (_clean(v) for v in ext.value.get_values_for_type(x509.DNSName)) if n]
    except (x509.ExtensionNotFound, ValueError):
        pass
    try:
        self_signed = subject == issuer
    except ValueError:
        self_signed = False
    return CertInfo(
        fingerprint=fingerprint(der),
        subject_cn=_attr(subject, NameOID.COMMON_NAME),
        subject_o=_attr(subject, NameOID.ORGANIZATION_NAME),
        issuer_cn=_attr(issuer, NameOID.COMMON_NAME),
        issuer_o=_attr(issuer, NameOID.ORGANIZATION_NAME),
        not_before=_epoch(cert, "not_valid_before"),
        not_after=_epoch(cert, "not_valid_after"),
        self_signed=self_signed,
        san=san[:MAX_SAN_NAMES],
    )


def name_matches(host: str, cert: CertInfo) -> bool:
    """Does ``host`` (the SNI) match the certificate's DNS names? (RFC 6125)

    The common name only counts when the certificate has no DNS SAN. A
    wildcard covers exactly one leftmost label.
    """
    host = host.lower().rstrip(".")
    names = cert.san or ([cert.subject_cn] if cert.subject_cn else [])
    for name in names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == name[2:]:
                return True
    return False
