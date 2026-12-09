"""Network access authentication (RADIUS, EAP, 802.1X) gathered in the single pass.

RADIUS (RFC 2865/2866/5176) runs between a NAS (switch, access point, VPN
concentrator) and the RADIUS server. 802.1X carries EAP between the client
(supplicant) and the switch or access point (authenticator) as EAPOL frames;
the authenticator relays the same EAP inside RADIUS EAP-Message attributes.

Privacy: user names and Calling-Station-Id identify people. They are never
stored in clear: each one is reduced to a keyed hash (random key per analysis)
that is only used to count distinct users and to follow an EAP conversation.
Neither the hash nor the name reaches the result, the AI or the logs. Reply
messages and EAP identities are not read at all.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import config
from ..tshark import field as fget

# RADIUS codes
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE = 4, 5
ACCESS_CHALLENGE = 11
STATUS_SERVER = 12
DISCONNECT_REQUEST, DISCONNECT_ACK, DISCONNECT_NAK = 40, 41, 42
COA_REQUEST, COA_ACK, COA_NAK = 43, 44, 45

REQUEST_CODES = {ACCESS_REQUEST, ACCOUNTING_REQUEST, STATUS_SERVER, DISCONNECT_REQUEST, COA_REQUEST}
# Response code -> request code it answers
RESPONSE_TO_REQUEST = {
    ACCESS_ACCEPT: ACCESS_REQUEST, ACCESS_REJECT: ACCESS_REQUEST, ACCESS_CHALLENGE: ACCESS_REQUEST,
    ACCOUNTING_RESPONSE: ACCOUNTING_REQUEST,
    DISCONNECT_ACK: DISCONNECT_REQUEST, DISCONNECT_NAK: DISCONNECT_REQUEST,
    COA_ACK: COA_REQUEST, COA_NAK: COA_REQUEST,
}
CODE_NAMES = {
    ACCESS_REQUEST: "Access-Request", ACCOUNTING_REQUEST: "Accounting-Request",
    STATUS_SERVER: "Status-Server", DISCONNECT_REQUEST: "Disconnect-Request",
    COA_REQUEST: "CoA-Request",
}

# EAP codes and the method types worth naming (IANA EAP registry)
EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE = 1, 2, 3, 4
EAP_IDENTITY, EAP_NAK = 1, 3
EAP_METHODS = {
    4: "MD5-Challenge", 6: "GTC", 13: "EAP-TLS", 17: "LEAP", 18: "EAP-SIM",
    21: "EAP-TTLS", 23: "EAP-AKA", 25: "PEAP", 26: "EAP-MSCHAPv2", 43: "EAP-FAST",
    47: "EAP-PSK", 50: "EAP-AKA'", 52: "EAP-pwd", 55: "TEAP",
}
EAPOL_EAP_PACKET, EAPOL_START = 0, 1

# RFC 5176 Error-Cause values seen in CoA-NAK / Disconnect-NAK
ERROR_CAUSES = {
    201: "Residual Session Context Removed", 202: "Invalid EAP Packet (Ignored)",
    401: "Unsupported Attribute", 402: "Missing Attribute", 403: "NAS Identification Mismatch",
    404: "Invalid Request", 405: "Unsupported Service", 406: "Unsupported Extension",
    407: "Invalid Attribute Value", 501: "Administratively Prohibited",
    502: "Request Not Routable (Proxy)", 503: "Session Context Not Found",
    504: "Session Context Not Removable", 505: "Other Proxy Processing Error",
    506: "Resources Unavailable", 507: "Request Initiated",
    508: "Multiple Session Selection Unsupported",
}


def method_name(eap_type: int) -> str:
    return EAP_METHODS.get(eap_type, "EAP type %d" % eap_type)


@dataclass
class RadiusTxn:
    """One RADIUS request (retransmissions included) and its answer."""

    client: str            # sender of the request (NAS, or the server for CoA/Disconnect)
    server: str            # receiver of the request
    server_port: int
    code: int              # request code
    first_ts: float
    copies: int = 1        # the request plus its retransmissions
    response_code: Optional[int] = None
    response_ts: Optional[float] = None
    user: Optional[str] = None      # keyed hash, never the name
    session: Optional[str] = None   # keyed hash of User-Name + Calling-Station-Id
    eap_method: Optional[int] = None  # EAP method of the conversation when it ended
    message_authenticator: bool = False
    eap: bool = False
    error_cause: Optional[int] = None


@dataclass
class EapNak:
    """A supplicant refused the method the server proposed (EAP Legacy Nak)."""

    transport: str               # "radius" or "eapol"
    proposed: Optional[int]      # method the server had offered, if seen
    desired: Optional[int]       # first method the client asked for instead


@dataclass
class EapolSession:
    """802.1X between one supplicant MAC and its authenticator."""

    supplicant: str
    authenticator: Optional[str] = None
    starts: int = 0
    identity_requests: int = 0
    responses: int = 0
    other_requests: int = 0
    method: Optional[int] = None
    successes: int = 0
    failures: int = 0


@dataclass
class AuthState:
    radius: List[RadiusTxn] = field(default_factory=list)
    # (client, client port, server, server port, id) -> index of the open txn
    radius_open: Dict[Tuple[str, int, str, int, str], int] = field(default_factory=dict)
    radius_auth: Dict[Tuple[str, int, str, int, str], str] = field(default_factory=dict)
    # EAP method last proposed in each RADIUS EAP conversation (hashed key)
    radius_methods: Dict[str, int] = field(default_factory=dict)
    naks: List[EapNak] = field(default_factory=list)
    eapol: Dict[str, EapolSession] = field(default_factory=dict)
    truncated: bool = False
    key: bytes = field(default_factory=lambda: os.urandom(16))

    def pseudonym(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        return hmac.new(self.key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value, 0) if value is not None else None
    except ValueError:
        return None


def track(auth: AuthState, layers: dict, chain: List[str], src: Optional[str],
          dst: Optional[str], ts: float) -> None:
    """Record the RADIUS / EAP / EAPOL facts of one packet (ICMP quotes excluded)."""
    if "icmp" in chain or "icmpv6" in chain:
        return
    if "radius" in chain and src and dst:
        _track_radius(auth, layers, src, dst, ts)
    elif "eapol" in chain:
        _track_eapol(auth, layers)


def _eap_fields(layers: dict) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    return (_int(fget(layers, "eap.code")), _int(fget(layers, "eap.type")),
            _int(fget(layers, "eap.desired_type")))


def _track_radius(auth: AuthState, layers: dict, src: str, dst: str, ts: float) -> None:
    code = _int(fget(layers, "radius.code"))
    rid = fget(layers, "radius.id")
    sport = _int(fget(layers, "udp.srcport")) or 0
    dport = _int(fget(layers, "udp.dstport")) or 0
    if code is None or rid is None:
        return
    eap_code, eap_type, desired = _eap_fields(layers)

    if code in REQUEST_CODES:
        key = (src, sport, dst, dport, rid)
        authenticator = fget(layers, "radius.authenticator") or ""
        index = auth.radius_open.get(key)
        # Same id and same Request Authenticator: a retransmission. A new
        # authenticator under the same id is a new request (the id wrapped).
        if index is not None and auth.radius_auth.get(key) == authenticator \
                and auth.radius[index].response_code is None:
            auth.radius[index].copies += 1
            return
        if len(auth.radius) >= config.MAX_RADIUS_TRANSACTIONS:
            auth.truncated = True
            return
        name = fget(layers, "radius.User_Name")
        station = fget(layers, "radius.Calling_Station_Id")
        user = auth.pseudonym(name)
        txn = RadiusTxn(
            client=src, server=dst, server_port=dport, code=code, first_ts=ts, user=user,
            session=auth.pseudonym("%s|%s" % (name or "", station or "")) if (name or station) else None,
            message_authenticator="radius_Message_Authenticator" in layers,
            eap=eap_code is not None,
        )
        auth.radius.append(txn)
        auth.radius_open[key] = len(auth.radius) - 1
        auth.radius_auth[key] = authenticator
        if eap_code == EAP_RESPONSE and eap_type == EAP_NAK:
            proposed = auth.radius_methods.get(txn.session) if txn.session else None
            auth.naks.append(EapNak("radius", proposed, desired))
        elif eap_code == EAP_RESPONSE and eap_type is not None and eap_type > EAP_NAK and txn.session:
            auth.radius_methods[txn.session] = eap_type
        return

    request_code = RESPONSE_TO_REQUEST.get(code)
    if request_code is None:
        return
    key = (dst, dport, src, sport, rid)
    index = auth.radius_open.get(key)
    if index is None:
        return  # the request is not in the capture
    txn = auth.radius[index]
    if txn.code != request_code or txn.response_code is not None:
        return
    txn.response_code = code
    txn.response_ts = ts
    txn.error_cause = _int(fget(layers, "radius.Error_Cause"))
    # The server's proposal (Access-Challenge carrying EAP-Request/method)
    if eap_code == EAP_REQUEST and eap_type is not None and eap_type > EAP_NAK and txn.session:
        auth.radius_methods[txn.session] = eap_type
    if code in (ACCESS_ACCEPT, ACCESS_REJECT) and txn.session:
        txn.eap_method = auth.radius_methods.get(txn.session)


def _track_eapol(auth: AuthState, layers: dict) -> None:
    eapol_type = _int(fget(layers, "eapol.type"))
    eth_src = fget(layers, "eth.src")
    eth_dst = fget(layers, "eth.dst")
    if eapol_type is None or not eth_src:
        return
    eap_code, eap_type, desired = _eap_fields(layers)
    from_supplicant = eapol_type == EAPOL_START or eap_code == EAP_RESPONSE
    if eapol_type not in (EAPOL_START, EAPOL_EAP_PACKET) or (eap_code is None and not from_supplicant):
        return
    supplicant = eth_src if from_supplicant else eth_dst
    if not supplicant:
        return
    supplicant = supplicant[:32]
    session = auth.eapol.get(supplicant)
    if session is None:
        if len(auth.eapol) >= config.MAX_EAPOL_SESSIONS:
            auth.truncated = True
            return
        session = auth.eapol[supplicant] = EapolSession(supplicant=supplicant)
    if not from_supplicant:
        session.authenticator = (eth_src or "")[:32]

    if eapol_type == EAPOL_START:
        session.starts += 1
    elif eap_code == EAP_RESPONSE:
        session.responses += 1
        if eap_type == EAP_NAK:
            auth.naks.append(EapNak("eapol", session.method, desired))
    elif eap_code == EAP_REQUEST:
        if eap_type == EAP_IDENTITY:
            session.identity_requests += 1
        else:
            session.other_requests += 1
            if eap_type is not None and eap_type > EAP_NAK:
                session.method = eap_type
    elif eap_code == EAP_SUCCESS:
        session.successes += 1
    elif eap_code == EAP_FAILURE:
        session.failures += 1
