# RADIUS, EAP and 802.1X

Roles: the **supplicant** (client) talks EAP over EAPOL (EtherType 0x888e, destination
01:80:c2:00:00:03) to the **authenticator** (switch port or access point). The
authenticator is the RADIUS client (**NAS**): it copies each EAP message into an
EAP-Message attribute of an Access-Request to the **RADIUS server** (NPS, ClearPass, ISE,
FreeRADIUS) and relays the server's answer back as EAPOL.

RADIUS codes (`radius.code`): 1 Access-Request, 2 Access-Accept, 3 Access-Reject,
11 Access-Challenge, 4/5 Accounting-Request/Response, 12 Status-Server, 40/41/42
Disconnect-Request/ACK/NAK, 43/44/45 CoA-Request/ACK/NAK. Ports: 1812 auth, 1813
accounting (legacy 1645/1646), 3799 CoA/Disconnect (server → NAS). A request and its answer
share `radius.id` and the UDP ports; a retransmission repeats the id and the Request
Authenticator. Wireshark links them with `radius.rspframe` / `radius.reqframe` and gives the
latency in `radius.time`.

Failure patterns:
- **Access-Reject**: the server evaluated the request and said no. The reason is only in the
  server log (NPS event 6273 with a reason code, ClearPass Access Tracker, ISE Live Logs).
  One user rejected → password, certificate, locked or expired account, group. Many users →
  policy, directory link (AD/LDAP), expired server certificate.
- **No answer at all**: server down, firewall on UDP 1812, NAS not registered as a client,
  or **shared secret mismatch** (the server cannot verify the request and drops it silently;
  the NAS retransmits and then fails over). Since the Blast-RADIUS fixes (CVE-2024-3596,
  July 2024) servers can be set to require Message-Authenticator (attribute 80) in every
  Access-Request; a NAS that does not send it (PAP/CHAP, old firmware) gets no answer.
- **Late answers / retransmissions**: NAS timeout is usually 3-5 s with 2-3 retries. Slow
  answers almost always come from the server's backend (AD/LDAP lookups, proxying), not the
  network.
- **CoA-NAK / Disconnect-NAK** with Error-Cause (101): 503 Session Context Not Found (the
  session ended or the identifiers do not match), 402 Missing Attribute, 401 Unsupported
  Attribute, 501 Administratively Prohibited (CoA not allowed from that server), 502 Request
  Not Routable.

EAP (`eap.code`: 1 Request, 2 Response, 3 Success, 4 Failure; `eap.type`: 1 Identity,
3 Legacy Nak, 4 MD5, 13 EAP-TLS, 21 TTLS, 25 PEAP, 26 MSCHAPv2, 43 FAST, 55 TEAP):
- Flow: Request/Identity → Response/Identity → server proposes a method (Access-Challenge
  with EAP-Request of that type) → TLS tunnel (PEAP/TTLS/EAP-TLS) → Success or Failure.
- **Legacy Nak** (type 3) from the client: it refuses the proposed method; `eap.desired_type`
  says which one it wants. Profile and server policy share no method.
- **EAP-Failure** right after the TLS exchange: often the client does not trust the server
  certificate (it aborts with a TLS alert) or the inner credentials are wrong.
- Request/Identity repeated with no Response: the device has no 802.1X supplicant (printer,
  camera, phone); the switch will fall back to MAB or a guest/auth-fail VLAN after its timer.
- EAPOL-Start with no Request back: 802.1X is not enabled on that port/SSID.

Privacy: user names (`radius.User_Name`, `eap.identity`) and Calling-Station-Id are not
available to this tool; findings only count distinct users.
