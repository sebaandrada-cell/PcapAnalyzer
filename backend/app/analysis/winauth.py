"""Windows authentication failures (Kerberos, SMB2 session setup, LDAP bind).

The answer from the domain controller or file server already says why a logon
failed: a Kerberos KRB-ERROR code, the NTSTATUS of an SMB2 SESSION_SETUP
response or the result code of an LDAP bindResponse (with the Active Directory
sub-code in its diagnostic message). Each answer is mapped to one reason and
counted per server.

Privacy: the Kerberos client name is reduced to the per-analysis keyed hash of
analysis/auth.py and only the number of distinct users reaches the result.
Realms, service names and the LDAP diagnostic text are not kept: only the AD
sub-code is parsed out of the latter.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .. import config
from ..tshark import field as fget

# Reasons on the user's side: the account or its credentials.
BAD_PASSWORD = "bad_password"
UNKNOWN_USER = "unknown_user"
LOCKED = "locked"
DISABLED = "disabled"
REVOKED = "revoked"                  # Kerberos 18: disabled, locked or expired
PASSWORD_EXPIRED = "password_expired"
ACCOUNT_EXPIRED = "account_expired"
RESTRICTED = "logon_restriction"     # hours, workstation, logon type
LOGON_FAILURE = "logon_failure"      # SMB STATUS_LOGON_FAILURE: user or password

# Reasons on the configuration side.
CLOCK_SKEW = "clock_skew"
ETYPE = "etype_unsupported"
SPN_UNKNOWN = "spn_unknown"
TICKET_REJECTED = "ticket_rejected"
LDAP_SIGNING = "ldap_signing_required"

ACCOUNT_REASONS = (BAD_PASSWORD, LOGON_FAILURE, UNKNOWN_USER, LOCKED, DISABLED, REVOKED,
                   PASSWORD_EXPIRED, ACCOUNT_EXPIRED, RESTRICTED)
CONFIG_REASONS = (CLOCK_SKEW, ETYPE, SPN_UNKNOWN, TICKET_REJECTED, LDAP_SIGNING)

# RFC 4120 section 7.5.9 and MS-KILE. 25 (pre-authentication required), 52
# (response too big, retry over TCP) and 68 (wrong realm, a referral) are part
# of a normal logon and are ignored.
KERBEROS_REASONS = {
    6: UNKNOWN_USER, 7: SPN_UNKNOWN, 12: RESTRICTED, 14: ETYPE, 18: REVOKED,
    23: PASSWORD_EXPIRED, 24: BAD_PASSWORD, 37: CLOCK_SKEW, 41: TICKET_REJECTED,
}
KRB_ERROR = 30

# NTSTATUS values of a failed SMB2 SESSION_SETUP ([MS-ERREF] 2.3.1).
SMB2_SESSION_SETUP = 1
NTSTATUS_REASONS = {
    0xC000006D: LOGON_FAILURE, 0xC000006A: BAD_PASSWORD, 0xC0000064: UNKNOWN_USER,
    0xC0000234: LOCKED, 0xC0000072: DISABLED, 0xC0000071: PASSWORD_EXPIRED,
    0xC0000224: PASSWORD_EXPIRED, 0xC0000193: ACCOUNT_EXPIRED,
    0xC000006F: RESTRICTED, 0xC0000070: RESTRICTED, 0xC000015B: RESTRICTED,
    0xC0000133: CLOCK_SKEW,
}

# LDAP bindResponse (protocolOp 1). 49 = invalidCredentials, refined by the AD
# sub-code after "data" in the diagnostic message; 8 and 13 mean the server
# refuses a simple or unsigned bind (LDAP signing / channel binding).
LDAP_BIND_RESPONSE = 1
LDAP_INVALID_CREDENTIALS = 49
LDAP_RESULT_REASONS = {8: LDAP_SIGNING, 13: LDAP_SIGNING}
AD_SUBCODES = {
    "525": UNKNOWN_USER, "52e": BAD_PASSWORD, "530": RESTRICTED, "531": RESTRICTED,
    "532": PASSWORD_EXPIRED, "533": DISABLED, "701": ACCOUNT_EXPIRED,
    "773": PASSWORD_EXPIRED, "775": LOCKED,
}
_AD_DATA = re.compile(r"\bdata ([0-9a-f]{3,4})\b", re.IGNORECASE)
# tshark 4.6 moved the bind result to ldap.bindResponse.resultCode, a field
# 4.2 rejects, so it cannot be requested. The Info column names the result in
# every version ("bindResponse(1) invalidCredentials (...)").
_INFO_BIND = re.compile(r"bindResponse\(\d+\) (\w+)")
LDAP_RESULT_NAMES = {"invalidCredentials": 49, "strongerAuthRequired": 8,
                     "confidentialityRequired": 13}


@dataclass
class WinAuthServer:
    """Failed answers from one server (domain controller, file server)."""

    reasons: Dict[str, int] = field(default_factory=dict)
    protocols: Set[str] = field(default_factory=set)
    clients: Set[str] = field(default_factory=set)
    users: Set[str] = field(default_factory=set)
    first_ts: Optional[float] = None


@dataclass
class WinAuthState:
    servers: Dict[str, WinAuthServer] = field(default_factory=dict)
    truncated: bool = False


def _int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value, 16)
        except ValueError:
            return None


def _record(state: WinAuthState, server: str, client: Optional[str], reason: str,
            protocol: str, user: Optional[str], ts: float) -> None:
    entry = state.servers.get(server)
    if entry is None:
        if len(state.servers) >= config.MAX_WINAUTH_SERVERS:
            state.truncated = True
            return
        entry = state.servers[server] = WinAuthServer(first_ts=ts)
    entry.reasons[reason] = entry.reasons.get(reason, 0) + 1
    entry.protocols.add(protocol)
    if client and len(entry.clients) < config.MAX_WINAUTH_CLIENTS:
        entry.clients.add(client)
    if user and len(entry.users) < config.MAX_WINAUTH_CLIENTS:
        entry.users.add(user)


def track(state: WinAuthState, layers: dict, chain: List[str], src: Optional[str],
          dst: Optional[str], ts: float, pseudonym: Callable[[Optional[str]], Optional[str]]) -> None:
    """Record a failed Windows logon answer (src is the server, dst the client)."""
    if not src or "icmp" in chain or "icmpv6" in chain:
        return
    if "kerberos" in chain:
        if _int(fget(layers, "kerberos.msg_type")) != KRB_ERROR:
            return
        reason = KERBEROS_REASONS.get(_int(fget(layers, "kerberos.error_code")) or 0)
        if reason:
            _record(state, src, dst, reason, "Kerberos",
                    pseudonym(fget(layers, "kerberos.CNameString")), ts)
    elif "smb2" in chain:
        if _int(fget(layers, "smb2.cmd")) != SMB2_SESSION_SETUP:
            return
        reason = NTSTATUS_REASONS.get(_int(fget(layers, "smb2.nt_status")) or 0)
        if reason:
            _record(state, src, dst, reason, "SMB2", None, ts)
    elif "ldap" in chain:
        if _int(fget(layers, "ldap.protocolOp")) != LDAP_BIND_RESPONSE:
            return
        code = _int(fget(layers, "ldap.resultCode"))
        if code is None:
            match_info = _INFO_BIND.search(fget(layers, "_ws.col.info") or "")
            code = LDAP_RESULT_NAMES.get(match_info.group(1)) if match_info else None
        if code == LDAP_INVALID_CREDENTIALS:
            match = _AD_DATA.search(fget(layers, "ldap.errorMessage") or "")
            reason: Optional[str] = AD_SUBCODES.get(match.group(1).lower(), BAD_PASSWORD) \
                if match else BAD_PASSWORD
        else:
            reason = LDAP_RESULT_REASONS.get(code or 0)
        if reason:
            _record(state, src, dst, reason, "LDAP", None, ts)


def split(entry: WinAuthServer, reasons: Tuple[str, ...]) -> Dict[str, int]:
    return {r: entry.reasons[r] for r in reasons if entry.reasons.get(r)}
