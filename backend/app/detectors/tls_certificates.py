"""Suspicious server certificates: expired, self-signed, default subject or a
name that does not match the SNI.

Only TLS 1.2 and older show the certificate; TLS 1.3 encrypts it.
"""
from __future__ import annotations

import datetime
from typing import Dict, List, Optional, Tuple

from .. import config
from ..analysis.certs import name_matches
from ..models import Issue

# reason -> (Spanish, English) phrase for the title
_REASONS = {
    "expired": ("caducado", "expired"),
    "not_yet_valid": ("aún no válido", "not yet valid"),
    "name_mismatch": ("nombre distinto del pedido", "name does not match"),
    "default_subject": ("asunto por defecto", "default subject"),
    "self_signed": ("autofirmado", "self-signed"),
}


def _date(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, OverflowError, OSError):
        return None


def _reasons(cert, sessions) -> List[str]:
    reasons = []
    times = [s.cert_ts for s in sessions if s.cert_ts is not None
             and s.cert_ts >= config.TLS_CERT_MIN_CAPTURE_EPOCH]
    skew = config.TLS_CERT_CLOCK_SKEW_S
    if times and cert.not_after is not None and max(times) > cert.not_after + skew:
        reasons.append("expired")
    if times and cert.not_before is not None and min(times) < cert.not_before - skew:
        reasons.append("not_yet_valid")
    if any(s.sni and not name_matches(s.sni, cert) for s in sessions):
        reasons.append("name_mismatch")
    if cert.subject_o and cert.subject_o.strip().lower() in config.TLS_CERT_DEFAULT_ORGS:
        reasons.append("default_subject")
    if cert.self_signed:
        reasons.append("self_signed")
    return reasons


def _explain(reason: str, cert, snis: List[str]) -> Tuple[str, str]:
    if reason == "expired":
        return ("Caducó el %s y el servidor lo sigue presentando: los clientes que validan "
                "cortan la conexión." % _date(cert.not_after),
                "It expired on %s and the server still presents it: clients that validate "
                "it drop the connection." % _date(cert.not_after))
    if reason == "not_yet_valid":
        return ("Solo es válido a partir del %s: o el certificado se emitió con fecha futura "
                "o el reloj del equipo que capturó está atrasado." % _date(cert.not_before),
                "It is only valid from %s on: either it was issued with a future date or "
                "the capturing host's clock is behind." % _date(cert.not_before))
    if reason == "name_mismatch":
        names = ", ".join((cert.san or [cert.subject_cn or "?"])[:5])
        return ("El cliente pidió %s pero el certificado es para %s: puede ser un proxy que "
                "intercepta TLS, un servidor mal configurado o un servicio que suplanta al "
                "real." % (", ".join(snis[:5]), names),
                "The client asked for %s but the certificate is for %s: it may be a proxy "
                "intercepting TLS, a misconfigured server or a service impersonating the "
                "real one." % (", ".join(snis[:5]), names))
    if reason == "default_subject":
        return ("La organización del asunto es «%s», el valor que OpenSSL propone si nadie lo "
                "cambia. Lo usan equipos sin configurar y mucho malware." % cert.subject_o,
                "The subject organisation is \"%s\", the value OpenSSL offers when nobody "
                "changes it. Unconfigured devices and plenty of malware use it." % cert.subject_o)
    return ("Está firmado por sí mismo, no por una autoridad: normal en la administración de "
            "un firewall o una impresora, raro en un servicio público.",
            "It is signed by itself, not by an authority: normal on a firewall or printer "
            "admin page, unusual on a public service.")


def detect(state) -> List[Issue]:
    groups: Dict[Tuple[str, str], list] = {}
    for session in state.tls_sessions.values():
        if session.cert_fp and session.cert_fp in state.tls_certs:
            groups.setdefault((session.server, session.cert_fp), []).append(session)

    issues: List[Issue] = []
    for (server, fp), sessions in groups.items():
        cert = state.tls_certs[fp]
        reasons = _reasons(cert, sessions)
        if not reasons:
            continue
        snis = sorted({s.sni for s in sessions if s.sni})
        mismatched = sorted({s.sni for s in sessions if s.sni and not name_matches(s.sni, cert)})
        texts = [_explain(r, cert, mismatched) for r in reasons]
        label = cert.subject_cn or (snis[0] if snis else server)
        es = ", ".join(_REASONS[r][0] for r in reasons)
        en = ", ".join(_REASONS[r][1] for r in reasons)
        severity = "info" if reasons == ["self_signed"] else "warning"
        issues.append(Issue(
            id="tls-cert-%d" % len(issues),
            type="tls_suspicious_certificate",
            severity=severity,
            title="Certificado TLS sospechoso de %s (%s)" % (server, es),
            detail=("El servidor %s presenta un certificado para «%s» en %d sesión(es). %s"
                    % (server, label, len(sessions), " ".join(t[0] for t in texts))),
            title_en="Suspicious TLS certificate from %s (%s)" % (server, en),
            detail_en=("Server %s presents a certificate for \"%s\" in %d session(s). %s"
                       % (server, label, len(sessions), " ".join(t[1] for t in texts))),
            conversation=server,
            evidence={
                "server": server,
                "reasons": reasons,
                "sessions": len(sessions),
                "stream_ids": sorted(s.stream_id for s in sessions)[:10],
                "server_names": snis[:5],
                "subject_cn": cert.subject_cn,
                "subject_o": cert.subject_o,
                "issuer_cn": cert.issuer_cn,
                "issuer_o": cert.issuer_o,
                "not_before": _date(cert.not_before),
                "not_after": _date(cert.not_after),
                "dns_names": cert.san[:5],
                "sha256": fp,
            },
        ))
    return issues
