"""Deterministic sample pcap generator (no external deps).

Crafts raw Ethernet/IPv4/TCP/UDP packets with struct and writes a classic
libpcap file. The generated capture exercises every detector in the analysis
engine:

  * TCP stream 0 (10.0.0.1:34567 -> 10.0.0.2:80): handshake, HTTP GET,
    2 retransmissions of the same segment, a zero-window ACK from the server,
    a window update and an HTTP 200 response.
  * TCP stream 1 (10.0.0.1:34568 -> 10.0.0.3:8443): SYN answered immediately
    with RST (firewall / closed-port pattern), no SYN-ACK ever seen.
  * TCP stream 2 (10.0.0.1:34569 -> 10.0.0.2:443): handshake followed by a
    fatal TLS alert handshake_failure (level 2, description 40) from the server.
  * DNS over UDP to 10.0.0.53: one fast query/response (20 ms), one slow
    query/response (700 ms) and one query that never gets a response.
  * TCP stream 3 (:8080): MSS 1240 negotiated, then a full-size segment
    retransmitted 3x with no ICMP feedback (mss_low + PMTUD black hole).
  * TCP stream 4 (:9090): 600 ms SYN -> SYN-ACK handshake.
  * ICMP Fragmentation Needed from 10.0.0.254 (path MTU 1400).
  * One fully fragmented UDP datagram + one missing its last fragment.
  * One-way ESP and unanswered IKE towards 10.0.0.6; bidirectional IKE with
    no ESP towards 10.0.0.7.
  * DNS errors: one SERVFAIL and three NXDOMAIN responses.
  * Gratuitous ARP: 10.0.0.99 claimed by two different MACs (duplicate IP).
"""
from __future__ import annotations

import struct

CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"
BLOCKED = "10.0.0.3"
ICMP_TARGET = "10.0.0.5"
VPN_GW_DEAD = "10.0.0.6"      # IKE unanswered + one-way ESP
VPN_GW_HALF = "10.0.0.7"      # IKE completes but no ESP follows
ROUTER = "10.0.0.254"
DNS_SERVER = "10.0.0.53"
DUP_IP = "10.0.0.99"          # claimed by two different MACs via ARP

MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")
MAC_DUP_1 = bytes.fromhex("02000000000a")
MAC_DUP_2 = bytes.fromhex("02000000000b")
MAC_BCAST = b"\xff" * 6

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ip(addr: str) -> bytes:
    return bytes(int(part) for part in addr.split("."))


def ipv4(src: str, dst: str, proto: int, payload: bytes,
         ip_id: int = 0x1234, flags_frag: int = 0x4000, ttl: int = 64) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), ip_id, flags_frag, ttl, proto, 0,
        _ip(src), _ip(dst),
    )
    csum = _checksum(header)
    return header[:10] + struct.pack("!H", csum) + header[12:] + payload


def mss_option(mss: int) -> bytes:
    return b"\x02\x04" + struct.pack("!H", mss)


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
        flags: int, window: int = 65535, payload: bytes = b"",
        options: bytes = b"") -> bytes:
    if len(options) % 4:
        options += b"\x01" * (4 - len(options) % 4)  # NOP padding
    offset = 5 + len(options) // 4
    header = struct.pack(
        "!HHIIBBHHH", sport, dport, seq, ack, offset << 4, flags, window, 0, 0
    ) + options
    pseudo = _ip(src) + _ip(dst) + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    csum = _checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    return ipv4(src, dst, 6, header + payload)


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes,
        ip_id: int = 0x1234, ttl: int = 64) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return ipv4(src, dst, 17, header + payload, ip_id=ip_id, ttl=ttl)


def dhcp(msg_type: int, xid: int, mac: bytes, yiaddr: str = "0.0.0.0",
         server_id: str = None, hostname: str = None, reply: bool = False,
         router: str = None, dns: tuple = ()) -> bytes:
    """Minimal BOOTP/DHCP payload (message type, optional server id/hostname)."""
    fixed = struct.pack("!BBBBIHH", 2 if reply else 1, 1, 6, 0, xid, 0, 0)
    fixed += _ip("0.0.0.0") + _ip(yiaddr) + _ip("0.0.0.0") + _ip("0.0.0.0")
    fixed += mac + b"\x00" * 10 + b"\x00" * 64 + b"\x00" * 128
    options = b"\x63\x82\x53\x63" + bytes([53, 1, msg_type])
    if hostname:
        options += bytes([12, len(hostname)]) + hostname.encode()
    if server_id:
        options += bytes([54, 4]) + _ip(server_id)
    if router:
        options += bytes([3, 4]) + _ip(router)
    if dns:
        options += bytes([6, 4 * len(dns)]) + b"".join(_ip(d) for d in dns)
    return fixed + options + b"\xff"


def _dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(txid: int, name: str) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + _dns_name(name) + struct.pack("!HH", 1, 1)


def dns_response(txid: int, name: str, addr: str = None, rcode: int = 0) -> bytes:
    question = _dns_name(name) + struct.pack("!HH", 1, 1)
    ancount = 1 if addr else 0
    body = struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, ancount, 0, 0) + question
    if addr:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _ip(addr)
    return body


def icmp_frag_needed(src: str, dst: str, mtu: int,
                     orig_src: str, orig_dst: str, orig_proto: int = 17,
                     orig_dport: int = 9999) -> bytes:
    """ICMP type 3 code 4 (Fragmentation Needed) quoting the original packet
    (a UDP datagram by default, or ESP with orig_proto=50)."""
    if orig_proto == 50:
        quoted = struct.pack("!II", 0x1001, 1)
    else:
        quoted = struct.pack("!HHHH", 40000 if orig_dport != 4500 else 4500,
                             orig_dport, 1508, 0)
    orig = ipv4(orig_src, orig_dst, orig_proto, quoted)
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + orig[:28]
    csum = _checksum(icmp)
    icmp = icmp[:2] + struct.pack("!H", csum) + icmp[4:]
    return ipv4(src, dst, 1, icmp)


def icmp_error(src: str, dst: str, icmp_type: int, code: int,
               orig_src: str, orig_dst: str, orig_proto: int = 17,
               orig_ports: tuple = (40000, 9999)) -> bytes:
    """Generic ICMP error (dest unreachable, time exceeded...) quoting the
    first 28 bytes of the offending datagram, as routers and hosts do."""
    if orig_proto == 17:
        inner = struct.pack("!HHHH", orig_ports[0], orig_ports[1], 20, 0)
    else:
        inner = struct.pack("!HHII", 40000, 80, 1, 0)
    orig = ipv4(orig_src, orig_dst, orig_proto, inner)
    icmp = struct.pack("!BBHI", icmp_type, code, 0, 0) + orig[:28]
    csum = _checksum(icmp)
    icmp = icmp[:2] + struct.pack("!H", csum) + icmp[4:]
    return ipv4(src, dst, 1, icmp)


def esp(src: str, dst: str, spi: int, seq: int) -> bytes:
    return ipv4(src, dst, 50, struct.pack("!II", spi, seq) + b"\xaa" * 40)


def ike_sa_init(ispi: bytes, rspi: bytes = b"\x00" * 8, response: bool = False) -> bytes:
    """Minimal IKEv2 IKE_SA_INIT header (no payloads)."""
    flags = 0x20 if response else 0x08  # response / initiator
    return ispi + rspi + struct.pack("!BBBBII", 0, 0x20, 34, flags, 0, 28)


def arp_announce(sender_mac: bytes, sender_ip: str) -> bytes:
    """Gratuitous ARP reply claiming sender_ip."""
    payload = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + sender_mac + _ip(sender_ip)
        + MAC_BCAST + _ip(sender_ip)
    )
    return MAC_BCAST + sender_mac + b"\x08\x06" + payload


def ip_fragments(src: str, dst: str, proto: int, payload: bytes, ip_id: int,
                 mtu: int = 1500, drop_last: bool = False):
    """Return the IPv4 fragments of one datagram that does not fit in mtu."""
    step = (mtu - 20) // 8 * 8
    frags = []
    offset = 0
    while offset < len(payload):
        chunk = payload[offset:offset + step]
        last = offset + len(chunk) >= len(payload)
        flags_frag = (0 if last else 0x2000) | (offset // 8)
        frags.append(ipv4(src, dst, proto, chunk, ip_id=ip_id, flags_frag=flags_frag))
        offset += len(chunk)
    return frags[:-1] if drop_last else frags


def udp_fragments(src: str, dst: str, sport: int, dport: int,
                  data_len: int, ip_id: int, drop_last: bool = False):
    """Return the IPv4 fragments of one oversized UDP datagram."""
    udp_packet = struct.pack("!HHHH", sport, dport, 8 + data_len, 0) + b"z" * data_len
    return ip_fragments(src, dst, 17, udp_packet, ip_id, drop_last=drop_last)


def esp_fragments(src: str, dst: str, spi: int, seq: int, size: int, ip_id: int,
                  drop_last: bool = False):
    """One ESP packet of `size` payload bytes, fragmented after encryption."""
    payload = struct.pack("!II", spi, seq) + b"\xaa" * (size - 8)
    return ip_fragments(src, dst, 50, payload, ip_id, drop_last=drop_last)


TLS_ALERT_HANDSHAKE_FAILURE = b"\x15\x03\x03\x00\x02\x02\x28"  # fatal (2), handshake_failure (40)


def tls_client_hello(sni: str = None) -> bytes:
    """Minimal valid ClientHello so the TLS dissector locks onto the stream."""
    body = (
        b"\x03\x03" + bytes(32)      # client_version + random
        + b"\x00"                     # session_id length
        + b"\x00\x02\x00\x2f"        # one cipher suite
        + b"\x01\x00"                # null compression
    )
    if sni:
        name = sni.encode()
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        server_name = struct.pack("!H", len(entry)) + entry
        ext = b"\x00\x00" + struct.pack("!H", len(server_name)) + server_name
        body += struct.pack("!H", len(ext)) + ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_server_hello_certificate(*certificates: bytes) -> bytes:
    """TLS 1.2 ServerHello + Certificate (DER chain, leaf first) in one record."""
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\xc0\x2f" + b"\x00"
    hello = b"\x02" + len(body).to_bytes(3, "big") + body
    chain = b"".join(len(c).to_bytes(3, "big") + c for c in certificates)
    chain = len(chain).to_bytes(3, "big") + chain
    cert_msg = b"\x0b" + len(chain).to_bytes(3, "big") + chain
    handshake = hello + cert_msg
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def tls_client_certificate(certificate: bytes) -> bytes:
    """Client Certificate message (mutual TLS), sent by the client."""
    chain = len(certificate).to_bytes(3, "big") + certificate
    chain = len(chain).to_bytes(3, "big") + chain
    msg = b"\x0b" + len(chain).to_bytes(3, "big") + chain
    return b"\x16\x03\x03" + struct.pack("!H", len(msg)) + msg


HTTP_PAYLOAD = (
    b"GET / HTTP/1.1\r\nHost: server.example\r\nUser-Agent: sample\r\n"
    b"Accept: */*\r\n\r\n" + b"x" * 24
)


# --- RADIUS / EAP / 802.1X ----------------------------------------------------
PAE_GROUP = bytes.fromhex("0180c2000003")  # 802.1X port access entity address


def eap(code: int, eap_id: int, eap_type: int = None, data: bytes = b"") -> bytes:
    """EAP packet: Request/Response carry a type, Success/Failure do not."""
    body = b"" if eap_type is None else bytes([eap_type]) + data
    return struct.pack("!BBH", code, eap_id, 4 + len(body)) + body


def radius(code: int, rid: int, attrs=(), authenticator: bytes = b"\x11" * 16) -> bytes:
    """RADIUS packet; ``attrs`` is a list of (type, value) pairs."""
    body = b"".join(bytes([t, 2 + len(v)]) + v for t, v in attrs)
    return struct.pack("!BBH", code, rid, 20 + len(body)) + authenticator + body


def eapol(dst: bytes, src: bytes, eapol_type: int, body: bytes = b"") -> bytes:
    """802.1X frame (EtherType 0x888e): type 0 EAP packet, 1 Start, 2 Logoff."""
    return dst + src + b"\x88\x8e" + struct.pack("!BBH", 2, eapol_type, len(body)) + body


LLDP_MULTICAST = bytes.fromhex("0180c200000e")
CDP_MULTICAST = bytes.fromhex("01000ccccccc")


def _lldp_tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack("!H", (tlv_type << 9) | len(value)) + value


def lldp(src_mac: bytes, chassis_mac: bytes, port_id: str, system_name: str = None,
         port_desc: str = None, vlan: int = None, mgmt_ip: str = None,
         system_desc: str = None) -> bytes:
    """LLDPDU (EtherType 0x88cc) as a switch port sends it to the attached host."""
    body = _lldp_tlv(1, b"\x04" + chassis_mac)                 # chassis id: MAC
    body += _lldp_tlv(2, b"\x05" + port_id.encode())           # port id: interface name
    body += _lldp_tlv(3, struct.pack("!H", 120))                # TTL
    if port_desc is not None:
        body += _lldp_tlv(4, port_desc.encode())
    if system_name is not None:
        body += _lldp_tlv(5, system_name.encode())
    if system_desc is not None:
        body += _lldp_tlv(6, system_desc.encode())
    if mgmt_ip is not None:
        addr = b"\x01" + _ip(mgmt_ip)                           # subtype IPv4
        body += _lldp_tlv(8, bytes([len(addr)]) + addr + b"\x02" + struct.pack("!I", 1) + b"\x00")
    if vlan is not None:
        body += _lldp_tlv(127, bytes.fromhex("0080c2") + b"\x01" + struct.pack("!H", vlan))
    body += _lldp_tlv(0, b"")
    return LLDP_MULTICAST + src_mac + b"\x88\xcc" + body


def _cdp_tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack("!HH", tlv_type, 4 + len(value)) + value


def cdp(src_mac: bytes, device_id: str, port_id: str, platform: str = None,
        native_vlan: int = None, mgmt_ip: str = None) -> bytes:
    """CDPv2 frame (802.3 + LLC/SNAP) as a Cisco switch port sends it."""
    tlvs = _cdp_tlv(0x0001, device_id.encode())
    if mgmt_ip is not None:
        address = b"\x01\x01\xcc" + struct.pack("!H", 4) + _ip(mgmt_ip)   # NLPID IP
        tlvs += _cdp_tlv(0x0002, struct.pack("!I", 1) + address)
    tlvs += _cdp_tlv(0x0003, port_id.encode())
    if platform is not None:
        tlvs += _cdp_tlv(0x0006, platform.encode())
    if native_vlan is not None:
        tlvs += _cdp_tlv(0x000A, struct.pack("!H", native_vlan))
    header = struct.pack("!BBH", 2, 180, 0)
    pdu = header + tlvs
    csum = _checksum(pdu)
    pdu = header[:2] + struct.pack("!H", csum) + tlvs
    llc = bytes.fromhex("aaaa0300000c2000") + pdu
    return CDP_MULTICAST + src_mac + struct.pack("!H", len(llc)) + llc


STP_MULTICAST = bytes.fromhex("0180c2000000")


def stp_bpdu(src_mac: bytes, tcn: bool = False, tc_flag: bool = False,
             bridge_mac: bytes = None) -> bytes:
    """802.1D BPDU over 802.3/LLC: a TCN, or a configuration BPDU (TC flag optional)."""
    if tcn:
        bpdu = struct.pack("!HBB", 0, 0, 0x80)
    else:
        bridge = struct.pack("!H", 0x8001) + (bridge_mac or src_mac)
        bpdu = struct.pack("!HBBB", 0, 0, 0x00, 0x01 if tc_flag else 0x00)
        bpdu += bridge + struct.pack("!I", 4) + bridge + struct.pack("!HHHHH", 0x8001, 0, 20 * 256, 2 * 256, 15 * 256)
    llc = b"\x42\x42\x03" + bpdu
    return STP_MULTICAST + src_mac + struct.pack("!H", len(llc)) + llc


def hsrp(src: str, group: int, state: int, virtual_ip: str, opcode: int = 0,
         priority: int = 100) -> bytes:
    """HSRPv1 hello/coup/resign (UDP 1985 to 224.0.0.2). States: 8 standby, 16 active."""
    payload = struct.pack("!BBBBBBBB", 0, opcode, state, 3, 10, priority, group, 0)
    payload += b"cisco\x00\x00\x00" + _ip(virtual_ip)
    return udp(src, "224.0.0.2", 1985, 1985, payload, ttl=1)


def vrrp(src: str, vrid: int, priority: int, virtual_ip: str) -> bytes:
    """VRRPv2 advertisement (IP protocol 112 to 224.0.0.18)."""
    body = struct.pack("!BBBBBBH", 0x21, vrid, priority, 1, 0, 1, 0) + _ip(virtual_ip) + b"\x00" * 8
    csum = _checksum(body)
    body = body[:6] + struct.pack("!H", csum) + body[8:]
    return ipv4(src, "224.0.0.18", 112, body, ttl=255)


def ospf(src: str, dst: str, router_id: str, msg_type: int, seq: int = 1) -> bytes:
    """OSPFv2 packet: type 1 Hello, 2 Database Description, 4 LS Update."""
    if msg_type == 2:
        body = struct.pack("!HBBI", 1500, 0x02, 0x07, seq)
    elif msg_type == 4:
        body = struct.pack("!I", 0)  # an LS Update carrying no LSA
    else:
        body = _ip("255.255.255.0") + struct.pack("!HBBII", 10, 0x02, 1, 40, 0) + _ip("0.0.0.0") * 2
    header = struct.pack("!BBH4s4sHH8s", 2, msg_type, 24 + len(body), _ip(router_id),
                         _ip("0.0.0.0"), 0, 0, b"\x00" * 8)
    csum = _checksum(header[:16] + body)
    header = header[:12] + struct.pack("!H", csum) + header[14:]
    return ipv4(src, dst, 89, header + body, ttl=1)


def build_sample_packets():
    """Return a list of (timestamp, raw_ethernet_frame) tuples."""

    def a2b(payload: bytes) -> bytes:  # frame client -> anywhere
        return MAC_B + MAC_A + b"\x08\x00" + payload

    def b2a(payload: bytes) -> bytes:  # frame server -> client
        return MAC_A + MAC_B + b"\x08\x00" + payload

    pkts = []

    # --- Stream 0: HTTP with retransmissions + zero window ---------------
    sp, dp, isn_a, isn_b = 34567, 80, 1000, 5000
    pkts.append((0.000, a2b(tcp(CLIENT, SERVER, sp, dp, isn_a, 0, SYN))))
    pkts.append((0.010, b2a(tcp(SERVER, CLIENT, dp, sp, isn_b, isn_a + 1, SYN | ACK))))
    pkts.append((0.020, a2b(tcp(CLIENT, SERVER, sp, dp, isn_a + 1, isn_b + 1, ACK))))
    data = tcp(CLIENT, SERVER, sp, dp, isn_a + 1, isn_b + 1, PSH | ACK, payload=HTTP_PAYLOAD)
    pkts.append((0.030, a2b(data)))
    pkts.append((0.230, a2b(data)))  # retransmission 1
    pkts.append((0.430, a2b(data)))  # retransmission 2
    ack_num = isn_a + 1 + len(HTTP_PAYLOAD)
    pkts.append((0.440, b2a(tcp(SERVER, CLIENT, dp, sp, isn_b + 1, ack_num, ACK, window=0))))  # zero window
    pkts.append((0.500, b2a(tcp(SERVER, CLIENT, dp, sp, isn_b + 1, ack_num, ACK, window=65535))))  # window update
    http_response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    )
    pkts.append((0.550, b2a(tcp(SERVER, CLIENT, dp, sp, isn_b + 1, ack_num, PSH | ACK,
                                payload=http_response))))

    # --- Stream 1: SYN -> immediate RST (firewall pattern) ---------------
    pkts.append((1.000, a2b(tcp(CLIENT, BLOCKED, 34568, 8443, 3000, 0, SYN))))
    pkts.append((1.005, b2a(tcp(BLOCKED, CLIENT, 8443, 34568, 0, 3001, RST | ACK))))

    # --- Stream 2: TLS fatal handshake_failure alert ---------------------
    sp, isn_a, isn_b = 34569, 2000, 6000
    pkts.append((2.000, a2b(tcp(CLIENT, SERVER, sp, 443, isn_a, 0, SYN))))
    pkts.append((2.010, b2a(tcp(SERVER, CLIENT, 443, sp, isn_b, isn_a + 1, SYN | ACK))))
    pkts.append((2.020, a2b(tcp(CLIENT, SERVER, sp, 443, isn_a + 1, isn_b + 1, ACK))))
    hello = tls_client_hello()
    pkts.append((2.030, a2b(tcp(CLIENT, SERVER, sp, 443, isn_a + 1, isn_b + 1, PSH | ACK, payload=hello))))
    pkts.append((2.050, b2a(tcp(SERVER, CLIENT, 443, sp, isn_b + 1, isn_a + 1 + len(hello), PSH | ACK,
                                payload=TLS_ALERT_HANDSHAKE_FAILURE))))

    # --- DNS: fast, slow (>500 ms) and unanswered -------------------------
    pkts.append((3.000, a2b(udp(CLIENT, DNS_SERVER, 53001, 53, dns_query(0x1111, "fast.example.com")))))
    pkts.append((3.020, b2a(udp(DNS_SERVER, CLIENT, 53, 53001, dns_response(0x1111, "fast.example.com", "93.184.216.34")))))
    pkts.append((4.000, a2b(udp(CLIENT, DNS_SERVER, 53002, 53, dns_query(0x2222, "slow.example.com")))))
    pkts.append((4.700, b2a(udp(DNS_SERVER, CLIENT, 53, 53002, dns_response(0x2222, "slow.example.com", "93.184.216.35")))))
    pkts.append((5.000, a2b(udp(CLIENT, DNS_SERVER, 53003, 53, dns_query(0x3333, "dead.example.com")))))

    # --- Stream 3: low MSS + PMTUD black hole ----------------------------
    # MSS 1240 negotiated, then a full-size (1240 B) segment retransmitted
    # 3 times with no ICMP frag-needed addressed to these hosts.
    sp, isn_a, isn_b = 34570, 7000, 8000
    pkts.append((6.000, a2b(tcp(CLIENT, SERVER, sp, 8080, isn_a, 0, SYN,
                                options=mss_option(1240)))))
    pkts.append((6.010, b2a(tcp(SERVER, CLIENT, 8080, sp, isn_b, isn_a + 1, SYN | ACK,
                                options=mss_option(1460)))))
    pkts.append((6.020, a2b(tcp(CLIENT, SERVER, sp, 8080, isn_a + 1, isn_b + 1, ACK))))
    big = tcp(CLIENT, SERVER, sp, 8080, isn_a + 1, isn_b + 1, ACK, payload=b"\x00" * 1240)
    pkts.append((6.030, a2b(big)))
    pkts.append((6.230, a2b(big)))  # full-size retransmission 1
    pkts.append((6.630, a2b(big)))  # full-size retransmission 2
    pkts.append((7.430, a2b(big)))  # full-size retransmission 3

    # --- Stream 4: slow TCP handshake (600 ms SYN -> SYN-ACK) ------------
    sp, isn_a, isn_b = 34571, 9000, 9500
    pkts.append((8.000, a2b(tcp(CLIENT, SERVER, sp, 9090, isn_a, 0, SYN,
                                options=mss_option(1460)))))
    pkts.append((8.600, b2a(tcp(SERVER, CLIENT, 9090, sp, isn_b, isn_a + 1, SYN | ACK,
                                options=mss_option(1460)))))
    pkts.append((8.620, a2b(tcp(CLIENT, SERVER, sp, 9090, isn_a + 1, isn_b + 1, ACK))))

    # --- ICMP Fragmentation Needed (path MTU 1400) ------------------------
    pkts.append((8.700, b2a(icmp_frag_needed(ROUTER, ICMP_TARGET, 1400,
                                             ICMP_TARGET, "10.0.0.8"))))

    # --- IP fragmentation: one complete datagram, one incomplete ----------
    for i, frag in enumerate(udp_fragments(CLIENT, SERVER, 40000, 9999,
                                           3000, ip_id=0x2001)):
        pkts.append((9.000 + i * 0.010, a2b(frag)))
    for frag in udp_fragments(CLIENT, SERVER, 40001, 9999,
                              3000, ip_id=0x2002, drop_last=True):
        pkts.append((9.100, a2b(frag)))

    # --- VPN: one-way ESP + unanswered IKE towards a dead gateway ---------
    for i in range(4):
        pkts.append((10.0 + i * 0.1, a2b(esp(CLIENT, VPN_GW_DEAD, 0xABCD0001, i + 1))))
    ispi_dead = b"\x11" * 8
    for i in range(3):
        pkts.append((11.0 + i * 0.5, a2b(udp(CLIENT, VPN_GW_DEAD, 500, 500,
                                             ike_sa_init(ispi_dead)))))

    # --- VPN: IKE completes but no ESP ever follows ------------------------
    ispi_half = b"\x22" * 8
    pkts.append((12.500, a2b(udp(CLIENT, VPN_GW_HALF, 500, 500,
                                 ike_sa_init(ispi_half)))))
    pkts.append((12.600, b2a(udp(VPN_GW_HALF, CLIENT, 500, 500,
                                 ike_sa_init(ispi_half, rspi=b"\x33" * 8,
                                             response=True)))))

    # --- DNS errors: one SERVFAIL + three NXDOMAIN -------------------------
    pkts.append((13.000, a2b(udp(CLIENT, DNS_SERVER, 53004, 53, dns_query(0x4444, "fail.example.com")))))
    pkts.append((13.020, b2a(udp(DNS_SERVER, CLIENT, 53, 53004, dns_response(0x4444, "fail.example.com", rcode=2)))))
    for i, txid in enumerate((0x5551, 0x5552, 0x5553)):
        name = "typo%d.example.com" % (i + 1)
        sport = 53005 + i
        pkts.append((13.1 + i * 0.1, a2b(udp(CLIENT, DNS_SERVER, sport, 53, dns_query(txid, name)))))
        pkts.append((13.12 + i * 0.1, b2a(udp(DNS_SERVER, CLIENT, 53, sport, dns_response(txid, name, rcode=3)))))

    # --- Duplicate IP: two MACs claim the same address via ARP -------------
    pkts.append((14.000, arp_announce(MAC_DUP_1, DUP_IP)))
    pkts.append((14.100, arp_announce(MAC_DUP_2, DUP_IP)))

    return pkts


def build_dhcp_packets():
    """Separate capture (kept out of the main sample so its counts stay put):
    one clean DORA, one NAK, and one DISCOVER that never gets an OFFER."""
    mac1 = bytes.fromhex("020000000011")
    mac2 = bytes.fromhex("020000000012")
    mac3 = bytes.fromhex("020000000013")
    srv = "10.0.0.1"
    pkts = []

    def c2s(payload: bytes, mac: bytes) -> bytes:
        return MAC_BCAST + mac + b"\x08\x00" + payload

    def s2c(payload: bytes, mac: bytes) -> bytes:
        return mac + MAC_A + b"\x08\x00" + payload

    def c_udp(msg: bytes) -> bytes:
        return udp("0.0.0.0", "255.255.255.255", 68, 67, msg)

    def s_udp(msg: bytes) -> bytes:
        return udp(srv, "255.255.255.255", 67, 68, msg)

    # Clean DORA for mac1 (xid 0x1001), ACK 120 ms after DISCOVER
    pkts.append((0.000, c2s(c_udp(dhcp(1, 0x1001, mac1, hostname="laptop-1")), mac1)))
    pkts.append((0.050, s2c(s_udp(dhcp(2, 0x1001, mac1, "10.0.0.50", srv, reply=True)), mac1)))
    pkts.append((0.080, c2s(c_udp(dhcp(3, 0x1001, mac1, hostname="laptop-1")), mac1)))
    pkts.append((0.120, s2c(s_udp(dhcp(5, 0x1001, mac1, "10.0.0.50", srv, reply=True)), mac1)))
    # mac2 REQUESTs a stale address and gets a NAK
    pkts.append((1.000, c2s(c_udp(dhcp(3, 0x2002, mac2, hostname="printer")), mac2)))
    pkts.append((1.010, s2c(s_udp(dhcp(6, 0x2002, mac2, "0.0.0.0", srv, reply=True)), mac2)))
    # mac3 DISCOVERs twice and nobody answers
    pkts.append((2.000, c2s(c_udp(dhcp(1, 0x3003, mac3, hostname="camera")), mac3)))
    pkts.append((4.000, c2s(c_udp(dhcp(1, 0x3003, mac3, hostname="camera")), mac3)))
    return pkts


def build_radius_packets():
    """Separate capture with RADIUS and 802.1X failures (kept out of the main sample).

    RADIUS between a NAS (switch, 10.2.0.10) and two servers:
      * alice: PEAP, Access-Accept in 30 ms (healthy).
      * bob: the server proposes PEAP, the client answers Legacy Nak asking for
        EAP-TLS, Access-Reject with EAP-Failure.
      * carol: PEAP, Access-Reject (twice, two attempts).
      * dave: answered with an Access-Accept only after a retransmission (3.5 s).
      * 10.2.0.21 never answers: one Access-Request sent three times, without
        Message-Authenticator (PAP).
      * The server sends a CoA-Request, the NAS answers CoA-NAK, Error-Cause 503.
    802.1X on the switch port side:
      * The switch asks 02:..:31 for its identity three times: no answer.
      * 02:..:32 sends EAPOL-Start three times: nobody answers.
      * 02:..:33 authenticates with PEAP and receives EAP-Failure.
    """
    nas, rad, dead = "10.2.0.10", "10.2.0.20", "10.2.0.21"
    sw = bytes.fromhex("020000000030")
    silent, starter, failing = (bytes.fromhex("02000000003%d" % n) for n in (1, 2, 3))
    msg_auth = (80, b"\x22" * 16)
    pkts = []
    auth_n = [0]

    def ra(attrs_code_id, src, dst, sport, dport):
        return MAC_A + MAC_B + b"\x08\x00" + udp(src, dst, sport, dport, attrs_code_id)

    def req(ts, rid, attrs, server=rad, port=1812, code=1, auth=None):
        if auth is None:
            auth_n[0] += 1
            auth = bytes([auth_n[0]]) * 16
        pkts.append((ts, ra(radius(code, rid, attrs, auth), nas, server, 50000, port)))
        return auth

    def rsp(ts, rid, code, attrs=(), server=rad, port=1812):
        pkts.append((ts, ra(radius(code, rid, attrs), server, nas, port, 50000)))

    def station(name):
        return (31, ("02-00-00-00-00-%02x" % len(name)).encode())

    def ident(name, eap_id=1):
        return [(1, name.encode()), station(name), (79, eap(2, eap_id, 1, name.encode())), msg_auth]

    def eap_req(name, body):
        return [(1, name.encode()), station(name), (79, body), msg_auth]

    # alice: healthy PEAP exchange
    req(0.000, 1, ident("alice"))
    rsp(0.010, 1, 11, [(79, eap(1, 2, 25, b"\x20")), msg_auth])
    req(0.020, 2, eap_req("alice", eap(2, 2, 25, b"\x00")))
    rsp(0.050, 2, 2, [(79, eap(3, 2)), msg_auth])
    # bob: server proposes PEAP, client wants EAP-TLS (Legacy Nak, desired 13)
    req(1.000, 3, ident("bob"))
    rsp(1.010, 3, 11, [(79, eap(1, 2, 25, b"\x20")), msg_auth])
    req(1.020, 4, eap_req("bob", eap(2, 2, 3, b"\x0d")))
    rsp(1.030, 4, 3, [(79, eap(4, 2)), msg_auth])
    # carol: two PEAP attempts, both rejected
    for k, base in enumerate((2.000, 2.500)):
        rid = 5 + 2 * k
        req(base, rid, ident("carol"))
        rsp(base + 0.010, rid, 11, [(79, eap(1, 2, 25, b"\x20")), msg_auth])
        req(base + 0.020, rid + 1, eap_req("carol", eap(2, 2, 25, b"\x00")))
        rsp(base + 0.060, rid + 1, 3, [(79, eap(4, 2)), (18, b"Authentication failed"), msg_auth])
    # dave: PAP request retransmitted, answered 3.5 s after the first copy
    auth = req(4.000, 9, [(1, b"dave"), (2, b"\x00" * 16)])
    req(7.000, 9, [(1, b"dave"), (2, b"\x00" * 16)], auth=auth)
    rsp(7.500, 9, 2)
    # a server that never answers: the same request three times
    auth = req(10.000, 10, [(1, b"erin"), (2, b"\x00" * 16)], server=dead)
    for ts in (13.000, 16.000):
        req(ts, 10, [(1, b"erin"), (2, b"\x00" * 16)], server=dead, auth=auth)
    # CoA-Request from the server to the NAS, answered CoA-NAK (Session Context Not Found)
    pkts.append((20.000, ra(radius(43, 50, [msg_auth]), rad, nas, 40000, 3799)))
    pkts.append((20.010, ra(radius(45, 50, [(101, struct.pack("!I", 503)), msg_auth]),
                            nas, rad, 3799, 40000)))

    # 802.1X: a host with no supplicant ignores three identity requests
    for k in range(3):
        pkts.append((30.000 + 30 * k, eapol(silent, sw, 0, eap(1, 1 + k, 1))))
    # EAPOL-Start nobody answers (802.1X not enabled on the port)
    for k in range(3):
        pkts.append((40.000 + 30 * k, eapol(PAE_GROUP, starter, 1)))
    # PEAP on the wire, ending in EAP-Failure
    pkts.append((50.000, eapol(failing, sw, 0, eap(1, 1, 1))))
    pkts.append((50.010, eapol(PAE_GROUP, failing, 0, eap(2, 1, 1, b"frank"))))
    pkts.append((50.020, eapol(failing, sw, 0, eap(1, 2, 25, b"\x20"))))
    pkts.append((50.030, eapol(PAE_GROUP, failing, 0, eap(2, 2, 25, b"\x00"))))
    pkts.append((50.200, eapol(failing, sw, 0, eap(4, 2))))

    pkts.sort(key=lambda item: item[0])
    return pkts


def build_troubleshooting_packets():
    """Separate capture (keeps the main sample's counts untouched) with the
    TCP-analysis and ICMP-error patterns Wireshark flags:

      * stream 0 (:5001): a lost segment followed by 5 duplicate ACKs and a
        fast retransmission
      * stream 1 (:5002): 6 pairs of reordered segments (1 out-of-order,
        5 reported by Wireshark as lost-segment + retransmission)
      * stream 2 (:5003): sender fills the 300-byte receive window 4 times
      * stream 3 (:5004): established connection that ends with a RST
      * ICMP errors: port unreachable, host unreachable, admin-prohibited x2,
        TTL exceeded x6
      * one DNS answer so the capture also teaches name resolution
    """
    c, srv, rtr, fw = "10.1.0.1", "10.1.0.2", "10.1.0.254", "10.1.0.253"
    pkts = []

    def a2b(payload: bytes) -> bytes:
        return MAC_B + MAC_A + b"\x08\x00" + payload

    def b2a(payload: bytes) -> bytes:
        return MAC_A + MAC_B + b"\x08\x00" + payload

    def handshake(t, sport, dport, isn_a, isn_b, win_b=65535):
        pkts.append((t, a2b(tcp(c, srv, sport, dport, isn_a, 0, SYN))))
        pkts.append((t + 0.010, b2a(tcp(srv, c, dport, sport, isn_b, isn_a + 1, SYN | ACK, window=win_b))))
        pkts.append((t + 0.020, a2b(tcp(c, srv, sport, dport, isn_a + 1, isn_b + 1, ACK))))

    seg = b"x" * 100

    # --- stream 0: lost segment, 5 duplicate ACKs, fast retransmission ------
    sp, dp, ia, ib = 40001, 5001, 1000, 9000
    handshake(0.000, sp, dp, ia, ib)
    pkts.append((0.030, a2b(tcp(c, srv, sp, dp, ia + 1, ib + 1, PSH | ACK, payload=seg))))
    pkts.append((0.040, b2a(tcp(srv, c, dp, sp, ib + 1, ia + 101, ACK))))
    for k in range(5):  # segments 3..7 arrive, segment 2 (seq ia+101) is missing
        t = 0.050 + k * 0.010
        pkts.append((t, a2b(tcp(c, srv, sp, dp, ia + 201 + k * 100, ib + 1, PSH | ACK, payload=seg))))
        pkts.append((t + 0.005, b2a(tcp(srv, c, dp, sp, ib + 1, ia + 101, ACK))))
    pkts.append((0.100, a2b(tcp(c, srv, sp, dp, ia + 101, ib + 1, PSH | ACK, payload=seg))))
    pkts.append((0.110, b2a(tcp(srv, c, dp, sp, ib + 1, ia + 701, ACK))))

    # --- stream 1: reordered segments ---------------------------------------
    # Wireshark only labels a late segment "out-of-order" (instead of a plain
    # retransmission) when it follows the jump within a tight window and the
    # round-trip time is not yet established: pair 0 is sent before the
    # handshake ACK on purpose, which yields exactly one such flag. The other
    # five pairs are reported as lost-segment + retransmission.
    sp, dp, ia, ib = 40002, 5002, 2000, 8000
    pkts.append((1.000, a2b(tcp(c, srv, sp, dp, ia, 0, SYN))))
    pkts.append((1.100, b2a(tcp(srv, c, dp, sp, ib, ia + 1, SYN | ACK))))
    pkts.append((1.1005, a2b(tcp(c, srv, sp, dp, ia + 101, ib + 1, PSH | ACK, payload=seg))))
    pkts.append((1.1015, a2b(tcp(c, srv, sp, dp, ia + 1, ib + 1, PSH | ACK, payload=seg))))
    pkts.append((1.200, a2b(tcp(c, srv, sp, dp, ia + 201, ib + 1, ACK))))
    pkts.append((1.250, b2a(tcp(srv, c, dp, sp, ib + 1, ia + 201, ACK))))
    for k in range(1, 6):
        t = 1.300 + k * 0.050
        base = ia + 1 + k * 200
        pkts.append((t, a2b(tcp(c, srv, sp, dp, base + 100, ib + 1, PSH | ACK, payload=seg))))
        pkts.append((t + 0.001, a2b(tcp(c, srv, sp, dp, base, ib + 1, PSH | ACK, payload=seg))))
        pkts.append((t + 0.003, b2a(tcp(srv, c, dp, sp, ib + 1, base + 200, ACK))))

    # --- stream 2: sender fills a 300-byte receive window four times --------
    sp, dp, ia, ib = 40003, 5003, 3000, 7000
    handshake(2.000, sp, dp, ia, ib, win_b=300)
    seq = ia + 1
    for k in range(4):
        t = 2.050 + k * 0.100
        for j in range(3):
            pkts.append((t + j * 0.001, a2b(tcp(c, srv, sp, dp, seq + j * 100, ib + 1, PSH | ACK, payload=seg))))
        pkts.append((t + 0.050, b2a(tcp(srv, c, dp, sp, ib + 1, seq + 300, ACK, window=300))))
        seq += 300

    # --- stream 3: established, then RST -----------------------------------
    sp, dp, ia, ib = 40004, 5004, 4000, 6000
    handshake(3.000, sp, dp, ia, ib)
    pkts.append((3.030, a2b(tcp(c, srv, sp, dp, ia + 1, ib + 1, PSH | ACK, payload=seg))))
    pkts.append((3.040, b2a(tcp(srv, c, dp, sp, ib + 1, ia + 101, PSH | ACK, payload=seg))))
    pkts.append((3.050, a2b(tcp(c, srv, sp, dp, ia + 101, ib + 101, ACK))))
    pkts.append((3.060, b2a(tcp(srv, c, dp, sp, ib + 101, ia + 101, RST | ACK))))

    # --- ICMP errors --------------------------------------------------------
    pkts.append((4.000, b2a(icmp_error(srv, c, 3, 3, c, srv))))                # port unreachable
    pkts.append((4.100, b2a(icmp_error(rtr, c, 3, 1, c, "10.1.0.77"))))        # host unreachable
    for k in range(2):
        pkts.append((4.200 + k * 0.1, b2a(icmp_error(fw, c, 3, 13, c, "10.1.0.88", 6))))  # admin prohibited
    for k in range(6):
        pkts.append((4.500 + k * 0.1, b2a(icmp_error(rtr, c, 11, 0, c, "10.1.0.99"))))    # TTL exceeded

    # --- one DNS answer (name resolution) -----------------------------------
    pkts.append((5.000, a2b(udp(c, "10.1.0.53", 53001, 53, dns_query(0x7001, "intranet.example.com")))))
    pkts.append((5.020, b2a(udp("10.1.0.53", c, 53, 53001, dns_response(0x7001, "intranet.example.com", srv)))))

    pkts.sort(key=lambda item: item[0])
    return pkts


# A DOS/PE header: "MZ", padding to e_lfanew and the usual DOS stub text.
PE_BODY = b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode" + b"\x00" * 100


def build_download_packets():
    """Clear-text HTTP downloads to 10.0.0.1 from 10.0.0.80, one per TCP stream:

      0. /invoice.pdf, Content-Type application/pdf, body is a PE  -> disguised
      1. /setup.exe, application/x-msdownload, body is a PE        -> honest
      2. /doc.pdf, application/pdf, body is a real PDF             -> clean
      3. /cat?token=s3cret, image/jpeg, gzip-encoded PE             -> disguised
      4. /readme.txt, text/plain, 20-byte body starting with "MZ"   -> too short
    """
    import gzip

    client, server = "10.0.0.1", "10.0.0.80"

    def a2b(payload: bytes) -> bytes:
        return MAC_B + MAC_A + b"\x08\x00" + payload

    def b2a(payload: bytes) -> bytes:
        return MAC_A + MAC_B + b"\x08\x00" + payload

    downloads = [
        (b"/invoice.pdf", b"application/pdf", PE_BODY, b""),
        (b"/setup.exe", b"application/x-msdownload", PE_BODY, b""),
        (b"/doc.pdf", b"application/pdf", b"%PDF-1.7\n" + b"x" * 200, b""),
        (b"/cat?token=s3cret", b"image/jpeg", gzip.compress(PE_BODY, mtime=0),
         b"Content-Encoding: gzip\r\n"),
        (b"/readme.txt", b"text/plain", b"MZ is a short note.\n", b""),
    ]
    pkts = []
    for index, (uri, ctype, body, extra) in enumerate(downloads):
        t, sport = float(index), 41000 + index
        request = b"GET " + uri + b" HTTP/1.1\r\nHost: files.example\r\n\r\n"
        response = (b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype + b"\r\n" + extra
                    + b"Content-Length: %d\r\n\r\n" % len(body) + body)
        pkts.append((t, a2b(tcp(client, server, sport, 80, 100, 0, SYN))))
        pkts.append((t + 0.01, b2a(tcp(server, client, 80, sport, 500, 101, SYN | ACK))))
        pkts.append((t + 0.02, a2b(tcp(client, server, sport, 80, 101, 501, ACK))))
        pkts.append((t + 0.03, a2b(tcp(client, server, sport, 80, 101, 501, PSH | ACK,
                                       payload=request))))
        pkts.append((t + 0.05, b2a(tcp(server, client, 80, sport, 501, 101 + len(request),
                                       PSH | ACK, payload=response))))
    return pkts


# --- VoIP (SIP + RTP) ----------------------------------------------------------
PHONE = "192.168.1.50"
PBX = "203.0.113.10"
SILENT_PBX = "198.51.100.20"


def sip_message(first_line: str, call_id: str, cseq: str, sdp=None, src: str = PHONE) -> bytes:
    """A SIP message; ``sdp`` = (ip, audio port) adds an SDP body."""
    body = ""
    headers = [first_line, "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%s" % (src, call_id),
               "From: <sip:100@example.test>;tag=a1", "To: <sip:200@example.test>",
               "Call-ID: %s" % call_id, "CSeq: %s" % cseq, "Max-Forwards: 70"]
    if sdp:
        ip, port = sdp
        body = ("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n"
                "m=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n") % (ip, ip, port)
        headers.append("Content-Type: application/sdp")
    headers.append("Content-Length: %d" % len(body))
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode()


def rtp_packet(seq: int, timestamp: int, ssrc: int, payload_type: int = 0) -> bytes:
    return struct.pack("!BBHII", 0x80, payload_type, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc) + b"\xff" * 160


def build_voip_packets():
    """SIP and RTP between a phone behind NAT (PHONE) and a PBX/provider:

      * call-oneway: answered, audio only phone -> PBX (one-way audio).
      * call-choppy: answered, audio both ways; phone -> PBX loses 1 packet in
        10 and packets arrive in bursts of ten (loss + jitter; tshark
        4.6 reports less jitter than 4.2 for the same packets).
      * call-clean: answered after a 401 challenge, clean audio both ways.
      * call-503: INVITE answered 503 (failed call).
      * call-busy: 486 Busy Here (user side, not a failure).
      * call-silent: INVITE to SILENT_PBX sent three times, never answered.
      * REGISTER: 401 challenge (normal), then 403 Forbidden.
    """
    def frame(payload: bytes) -> bytes:
        return MAC_B + MAC_A + b"\x08\x00" + payload

    def sip(t, src, dst, message):
        return (t, frame(udp(src, dst, 5060, 5060, message)))

    pkts = []

    def call(t0, call_id, phone_port, pbx_port, both=True, loss_every=0, bursts=False, challenge=False):
        t = t0
        if challenge:
            pkts.append(sip(t, PHONE, PBX, sip_message("INVITE sip:200@example.test SIP/2.0", call_id, "1 INVITE", (PHONE, phone_port))))
            pkts.append(sip(t + 0.02, PBX, PHONE, sip_message("SIP/2.0 401 Unauthorized", call_id, "1 INVITE", src=PBX)))
            t += 0.05
        pkts.append(sip(t, PHONE, PBX, sip_message("INVITE sip:200@example.test SIP/2.0", call_id, "2 INVITE", (PHONE, phone_port))))
        pkts.append(sip(t + 0.03, PBX, PHONE, sip_message("SIP/2.0 100 Trying", call_id, "2 INVITE", src=PBX)))
        pkts.append(sip(t + 0.05, PBX, PHONE, sip_message("SIP/2.0 200 OK", call_id, "2 INVITE", (PBX, pbx_port), src=PBX)))
        pkts.append(sip(t + 0.06, PHONE, PBX, sip_message("ACK sip:200@example.test SIP/2.0", call_id, "2 ACK")))
        for i in range(250):
            ts = t + 0.1 + i * 0.02
            if not (loss_every and i and i % loss_every == 0):
                # Bursts: groups of ten held back and released together (no reordering).
                delay = (9 - i % 10) * 0.02 if bursts else 0.0
                pkts.append((ts + delay, frame(udp(PHONE, PBX, phone_port, pbx_port,
                                                   rtp_packet(1000 + i, 8000 + 160 * i, 0x1111AAAA)))))
            if both:
                pkts.append((ts + 0.001, frame(udp(PBX, PHONE, pbx_port, phone_port,
                                                   rtp_packet(5000 + i, 1000 + 160 * i, 0x2222BBBB)))))

    call(100.0, "call-oneway", 40000, 50000, both=False)
    call(110.0, "call-choppy", 40002, 50002, loss_every=10, bursts=True)
    call(120.0, "call-clean", 40004, 50004, challenge=True)
    pkts.append(sip(130.0, PHONE, PBX, sip_message("INVITE sip:300@example.test SIP/2.0", "call-503", "1 INVITE", (PHONE, 40006))))
    pkts.append(sip(130.05, PBX, PHONE, sip_message("SIP/2.0 503 Service Unavailable", "call-503", "1 INVITE", src=PBX)))
    pkts.append(sip(131.0, PHONE, PBX, sip_message("INVITE sip:400@example.test SIP/2.0", "call-busy", "1 INVITE", (PHONE, 40008))))
    pkts.append(sip(131.05, PBX, PHONE, sip_message("SIP/2.0 486 Busy Here", "call-busy", "1 INVITE", src=PBX)))
    for n, delay in enumerate((0.0, 0.5, 1.5)):
        pkts.append(sip(132.0 + delay, PHONE, SILENT_PBX, sip_message("INVITE sip:500@example.test SIP/2.0", "call-silent", "1 INVITE", (PHONE, 40010))))
    pkts.append(sip(140.0, PHONE, PBX, sip_message("REGISTER sip:example.test SIP/2.0", "reg-1", "1 REGISTER")))
    pkts.append(sip(140.02, PBX, PHONE, sip_message("SIP/2.0 401 Unauthorized", "reg-1", "1 REGISTER", src=PBX)))
    pkts.append(sip(140.05, PHONE, PBX, sip_message("REGISTER sip:example.test SIP/2.0", "reg-1", "2 REGISTER")))
    pkts.append(sip(140.07, PBX, PHONE, sip_message("SIP/2.0 403 Forbidden", "reg-1", "2 REGISTER", src=PBX)))
    pkts.sort(key=lambda p: p[0])
    return pkts


# --- Wi-Fi in monitor mode (radiotap + 802.11) -------------------------------
LINKTYPE_RADIOTAP = 127
AP = bytes.fromhex("0200000000a1")
ROGUE_AP = bytes.fromhex("0200000000a2")
GOOD_CLIENT = bytes.fromhex("0200000000c1")
FAR_CLIENT = bytes.fromhex("0200000000c2")
REFUSED_CLIENT = bytes.fromhex("0200000000c3")


def radiotap(signal_dbm: int, channel_mhz: int = 2437, rate_mbps: float = 0) -> bytes:
    """Radiotap header with Channel and dBm antenna signal, and Rate if given."""
    present = (1 << 3) | (1 << 5)
    # channel (u16 freq + u16 flags, 2-byte aligned) + signal (s8)
    body = struct.pack("<HHb", channel_mhz, 0x00A0, signal_dbm)
    if rate_mbps:
        present |= 1 << 2
        body = struct.pack("<BB", int(rate_mbps * 2), 0) + body  # rate (u8, 500 kbit/s units) + pad
    return struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body


def wlan_header(type_subtype: int, flags: int, addr1: bytes, addr2: bytes, addr3: bytes,
                seq: int = 0) -> bytes:
    frame_type, subtype = type_subtype >> 4, type_subtype & 0x0F
    fc0 = (subtype << 4) | (frame_type << 2)
    return struct.pack("<BBH", fc0, flags, 0) + addr1 + addr2 + addr3 + struct.pack("<H", seq << 4)


def wlan_data(src: bytes, bssid: bytes, to_ds: bool, signal: int, seq: int, retry: bool = False) -> bytes:
    """An open-network data frame carrying a small UDP datagram."""
    flags = (0x01 if to_ds else 0x02) | (0x08 if retry else 0)
    dst = MAC_BCAST
    addrs = (bssid, src, dst) if to_ds else (dst, bssid, src)
    llc = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"
    ip_payload = udp("10.20.0.%d" % (src[-1] % 200), "10.20.0.1", 5000, 5001, b"x" * 64, ip_id=seq)
    return radiotap(signal) + wlan_header(0x20, flags, *addrs, seq=seq) + llc + ip_payload


def wlan_mgmt(type_subtype: int, src: bytes, dst: bytes, bssid: bytes, body: bytes, signal: int = -50) -> bytes:
    return radiotap(signal) + wlan_header(type_subtype, 0, dst, src, bssid) + body


def build_wifi_packets():
    """A monitor-mode capture on channel 6:

      * GOOD_CLIENT: 200 data frames at -50 dBm, 2 % retries.
      * FAR_CLIENT: 200 data frames at -82 dBm, 30 % retries; the AP then
        deauthenticates it three times with reason 15 (4-way handshake timeout).
      * GOOD_CLIENT leaves once (disassociation reason 8, normal).
      * REFUSED_CLIENT: association answered with status 17 (AP full), twice.
      * ROGUE_AP: 40 broadcast deauthentications within one second.
    """
    pkts = []
    t = 1000.0
    for i in range(200):
        pkts.append((t + i * 0.01, wlan_data(GOOD_CLIENT, AP, True, -50, i, retry=(i % 50 == 0))))
        pkts.append((t + i * 0.01 + 0.005, wlan_data(FAR_CLIENT, AP, True, -82, i, retry=(i % 10 < 3))))
    for n in range(3):
        pkts.append((1003.0 + n, wlan_mgmt(0x0C, AP, FAR_CLIENT, AP, struct.pack("<H", 15))))
    pkts.append((1006.0, wlan_mgmt(0x0A, GOOD_CLIENT, AP, AP, struct.pack("<H", 8))))
    for n in range(2):
        pkts.append((1007.0 + n, wlan_mgmt(0x01, AP, REFUSED_CLIENT, AP, struct.pack("<HHH", 0x0401, 17, 0))))
    for n in range(40):
        pkts.append((1010.0 + n * 0.02, wlan_mgmt(0x0C, ROGUE_AP, MAC_BCAST, ROGUE_AP, struct.pack("<H", 7))))
    pkts.sort(key=lambda p: p[0])
    return pkts


AP2 = bytes.fromhex("0200000000a3")
NEIGHBOUR_AP = bytes.fromhex("0200000000a4")
WRONG_PSK_CLIENT = bytes.fromhex("0200000000c4")
ROAMING_CLIENT = bytes.fromhex("0200000000c5")
SLOW_CLIENT = bytes.fromhex("0200000000c6")
FAST_CLIENT = bytes.fromhex("0200000000c7")
SSID = b"SecretNet"
NONCE, MIC = b"\x5a" * 32, b"\x6b" * 16
# EAPOL-Key Key Information of the 4-way handshake messages (HMAC-SHA1-AES).
KEY_M1, KEY_M2, KEY_M3, KEY_M4 = 0x008A, 0x010A, 0x13CA, 0x030A
RATES = b"\x01\x04\x82\x84\x8b\x96"  # Supported Rates element; no SSID in (re)association


def wlan_payload(src: bytes, dst: bytes, from_ap: bool, ethertype: int, payload: bytes,
                 seq: int = 0, rate: float = 0, channel_mhz: int = 2437) -> bytes:
    """A data frame between an access point and a client."""
    flags = 0x02 if from_ap else 0x01
    addrs = (dst, src, src) if from_ap else (dst, src, dst)
    llc = b"\xaa\xaa\x03\x00\x00\x00" + struct.pack("!H", ethertype)
    return radiotap(-50, channel_mhz, rate) + wlan_header(0x20, flags, *addrs, seq=seq) + llc + payload


def eapol_key(src: bytes, dst: bytes, key_info: int, replay: int, channel_mhz: int = 2437) -> bytes:
    from_ap = bool(key_info & 0x0080)
    body = (struct.pack("!BHHQ", 2, key_info, 16, replay) + NONCE + b"\x00" * 16 + b"\x00" * 8
            + b"\x00" * 8 + (MIC if key_info & 0x0100 else b"\x00" * 16) + struct.pack("!H", 0))
    eapol = struct.pack("!BBH", 2, 3, len(body)) + body
    return wlan_payload(src, dst, from_ap, 0x888E, eapol, channel_mhz=channel_mhz)


def eap_packet(src: bytes, dst: bytes, from_ap: bool, code: int, ident: int, channel_mhz: int) -> bytes:
    eap = struct.pack("!BBHBB", code, ident, 6, 25, 0x20 if code == 1 else 0)  # PEAP, no identity
    return wlan_payload(src, dst, from_ap, 0x888E, struct.pack("!BBH", 2, 0, len(eap)) + eap,
                        channel_mhz=channel_mhz)


def handshake(pkts, ap: bytes, client: bytes, t: float, channel_mhz: int = 2437, step: float = 0.01) -> float:
    for n, info in enumerate((KEY_M1, KEY_M2, KEY_M3, KEY_M4)):
        src, dst = (ap, client) if info & 0x0080 else (client, ap)
        pkts.append((t + n * step, eapol_key(src, dst, info, 1 + n // 2, channel_mhz)))
    return t + 3 * step


def beacon(ap: bytes, channel: int, utilisation=None, stations: int = 0) -> bytes:
    tags = struct.pack("BB", 0, len(SSID)) + SSID + b"\x01\x04\x82\x84\x8b\x96" + struct.pack("BBB", 3, 1, channel)
    if utilisation is not None:
        tags += struct.pack("<BBHBH", 11, 5, stations, utilisation, 0)
    mhz = 2407 + 5 * channel
    body = struct.pack("<QHH", 0, 100, 0x0431) + tags
    return radiotap(-60, mhz) + wlan_header(0x08, 0, MAC_BCAST, ap, ap) + body


def build_wifi_more_packets():
    """Handshakes, roaming and airtime in one monitor-mode capture:

      * AP (channel 6) beacons with QBSS Load 200/255 (78 %), 12 clients;
        AP2 (channel 11) at 50/255; NEIGHBOUR_AP beacons on channel 6 without
        the element. All beacons carry the SSID ``SecretNet``.
      * WRONG_PSK_CLIENT answers message 1 four times and the AP never sends
        message 3, then deauthenticates it with reason 15.
      * ROAMING_CLIENT completes a handshake with AP, roams to AP2 with a full
        802.1X login (EAP) and a handshake, 400 ms in all, and back to AP with
        802.11r (Fast Transition) in 20 ms.
      * SLOW_CLIENT sends 150 data frames at 1 Mbit/s, FAST_CLIENT 150 at 54.
    """
    pkts = []
    for n in range(20):
        t = 2000.0 + n * 0.1024
        pkts.append((t, beacon(AP, 6, 200, 12)))
        pkts.append((t + 0.01, beacon(AP2, 11, 50, 3)))
        pkts.append((t + 0.02, beacon(NEIGHBOUR_AP, 6)))
    for n in range(4):
        t = 2001.0 + n * 1.0
        pkts.append((t, eapol_key(AP, WRONG_PSK_CLIENT, KEY_M1, 1 + n)))
        pkts.append((t + 0.01, eapol_key(WRONG_PSK_CLIENT, AP, KEY_M2, 1 + n)))
    pkts.append((2005.0, wlan_mgmt(0x0C, AP, WRONG_PSK_CLIENT, AP, struct.pack("<H", 15))))
    # Roaming client: joins AP, then roams to AP2 (slow, full 802.1X) and back with FT.
    handshake(pkts, AP, ROAMING_CLIENT, 2006.0)
    t = 2007.0
    pkts.append((t, wlan_mgmt(0x02, ROAMING_CLIENT, AP2, AP2, struct.pack("<HH", 0x0431, 10) + AP + RATES)))
    pkts.append((t + 0.005, wlan_mgmt(0x03, AP2, ROAMING_CLIENT, AP2, struct.pack("<HHH", 0x0431, 0, 1) + RATES)))
    for n in range(5):
        pkts.append((t + 0.05 + n * 0.06, eap_packet(AP2, ROAMING_CLIENT, True, 1, n, 2462)))
        pkts.append((t + 0.08 + n * 0.06, eap_packet(ROAMING_CLIENT, AP2, False, 2, n, 2462)))
    end = handshake(pkts, AP2, ROAMING_CLIENT, 2007.37, 2462)
    assert abs(end - 2007.40) < 1e-9
    pkts.append((2007.45, wlan_payload(ROAMING_CLIENT, AP2, False, 0x0800, udp("10.20.0.5", "10.20.0.1", 5000, 5001, b"y" * 32), rate=54, channel_mhz=2462)))
    t = 2009.0
    pkts.append((t, wlan_mgmt(0x0B, ROAMING_CLIENT, AP, AP, struct.pack("<HHH", 2, 1, 0))))
    pkts.append((t + 0.005, wlan_mgmt(0x0B, AP, ROAMING_CLIENT, AP, struct.pack("<HHH", 2, 2, 0))))
    pkts.append((t + 0.01, wlan_mgmt(0x02, ROAMING_CLIENT, AP, AP, struct.pack("<HH", 0x0431, 10) + AP2 + RATES)))
    pkts.append((t + 0.02, wlan_mgmt(0x03, AP, ROAMING_CLIENT, AP, struct.pack("<HHH", 0x0431, 0, 1) + RATES)))
    for i in range(150):
        t = 2010.0 + i * 0.01
        data = udp("10.20.0.6", "10.20.0.1", 5000, 5001, b"z" * 32, ip_id=i)
        pkts.append((t, wlan_payload(SLOW_CLIENT, AP, False, 0x0800, data, seq=i, rate=1)))
        data = udp("10.20.0.7", "10.20.0.1", 5000, 5001, b"z" * 32, ip_id=i)
        pkts.append((t + 0.005, wlan_payload(FAST_CLIENT, AP, False, 0x0800, data, seq=i, rate=54)))
    pkts.sort(key=lambda p: p[0])
    return pkts


# The sample capture is dated (Tuesday 2026-11-17 09:12:04 UTC): the demo shows
# clock times, and a capture from 1970 looks broken. Captures built by a test
# keep the times the test gives them.
SAMPLE_START = 1794906724


def write_pcap(path: str, packets=None, linktype: int = 1) -> None:
    if packets is None:
        packets = [(SAMPLE_START + ts, frame) for ts, frame in build_sample_packets()]
    with open(path, "wb") as fh:
        fh.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, frame in packets:
            sec, usec = divmod(int(round(ts * 1_000_000)), 1_000_000)
            fh.write(struct.pack("!IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/sample.pcap"
    write_pcap(out)
    print("wrote %s (%d packets)" % (out, len(build_sample_packets())))
