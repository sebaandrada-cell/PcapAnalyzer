"""Application protocols the diagnosis needs, rebuilt field by field.

Names (DNS, TLS server name, HTTP host, DHCP, RADIUS users) go through the same
mapper, so a name looked up in DNS is still recognisable in TLS. Text protocols
(HTTP, SIP) are written again from the few values worth keeping instead of
being edited in place: a header nobody listed here cannot survive.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import struct
from typing import Callable, Dict, List, Optional, Set, Tuple

from .frame import Frame
from .mapping import Mapper

_MAX_MEDIA = 100_000
_CLASSES = frozenset({1, 3, 254, 255})
_HTTP_REQUEST = re.compile(
    rb"(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|REPORT|MKCOL|MOVE|COPY|LOCK|UNLOCK)"
    rb" ([^ \r\n]+) HTTP/(1\.[01])\r\n")
_HTTP_RESPONSE = re.compile(rb"HTTP/(1\.[01]) ([1-5][0-9][0-9])[ \r]")
_HOST = re.compile(rb"\r\nHost:[ \t]*([^\r\n]{1,255})\r\n", re.I)
_SIP_METHODS = (b"INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|PRACK|SUBSCRIBE|NOTIFY|PUBLISH|INFO|REFER|"
                b"MESSAGE|UPDATE")
_SIP_REQUEST = re.compile(rb"(" + _SIP_METHODS + rb") [^ \r\n]+ SIP/2\.0\r\n")
_SIP_RESPONSE = re.compile(rb"SIP/2\.0 ([1-6][0-9][0-9])[ \r]")
_SIP_CALL_ID = re.compile(rb"\r\n(?:Call-ID|i)[ \t]*:[ \t]*([^\r\n]+)\r\n", re.I)
_SIP_CSEQ = re.compile(rb"\r\nCSeq[ \t]*:[ \t]*([0-9]{1,10})[ \t]+(" + _SIP_METHODS + rb")\r\n", re.I)
_SDP_ADDRESS = re.compile(rb"c=IN IP(4|6) ([0-9A-Fa-f:.]+)")
_SDP_MEDIA = re.compile(rb"m=(audio|video) ([0-9]{1,5})(?:/[0-9]+)? (RTP/S?AVPF?)((?: [0-9]{1,3}){1,32})\r?$")
_SDP_CODEC = re.compile(
    rb"a=rtpmap:([0-9]{1,3}) (PCMU|PCMA|GSM|G722|G723|G729|G726-(?:16|24|32|40)|L16|opus|iLBC|speex|"
    rb"AMR|AMR-WB|EVS|CN|telephone-event|H26[1345]|VP[89]|AV1|red|rtx|ulpfec)/([0-9]{4,6})", re.I)
_TLS_VERSIONS = frozenset({0x0300, 0x0301, 0x0302, 0x0303, 0x0304})
_HELLO_RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_ALPN = frozenset({b"h2", b"http/1.1", b"http/1.0", b"h3", b"dot", b"acme-tls/1"})
# Extensions copied whole: lists of supported algorithms and versions.
_PLAIN_EXTENSIONS = frozenset({5, 10, 11, 13, 23, 43, 45, 50, 0xFF01})
_KISS_CODES = frozenset({b"RATE", b"DENY", b"RSTR", b"INIT", b"STEP", b"ACST", b"AUTH", b"AUTO",
                         b"BCST", b"CRYP", b"DROP", b"MCST", b"NKEY", b"NTSN", b"RMOT"})
_CLOCKS = frozenset({b"GPS\0", b"GNSS", b"PPS\0", b"ATOM", b"DCF\0", b"DCFa", b"MSF\0", b"GAL\0",
                     b"GOES", b"PTP\0", b"LOCL", b"PTB\0", b"NIST", b"USNO", b"CDMA", b"IRIG"})
DhcpOption = Callable[[bytes], Optional[bytes]]
Ethernet = Callable[[Frame, int, int, int], None]


class Payloads:
    def __init__(self, mapper: Mapper, ethernet: Ethernet) -> None:
        self.map = mapper
        self._ethernet = ethernet
        # (original address, port) announced in SDP: the only packets treated as RTP.
        self._media: Set[Tuple[bytes, int]] = set()
        same: DhcpOption = lambda value: value
        self._dhcp_options: Dict[int, DhcpOption] = {
            1: same, 26: same, 51: same, 53: same, 55: same, 57: same, 58: same, 59: same,
            3: self._addresses, 6: self._addresses, 28: self._addresses, 42: self._addresses,
            50: self._addresses, 54: self._addresses, 12: self.map.name, 15: self.map.name, 61: self._client_id,
        }

    @staticmethod
    def guarded(handler: Callable[..., None], *args: object) -> None:
        """A malformed message keeps what was rebuilt; the packet goes on."""
        try:
            handler(*args)
        except (IndexError, ValueError, struct.error):
            pass

    # -- dispatch ----------------------------------------------------------
    def tcp(self, f: Frame, at: int, end: int, sport: int, dport: int) -> None:
        head = f.data[at:at + 8]
        ports = (sport, dport)
        if head[0] in (20, 21, 22, 23) and len(head) >= 5 and \
                int.from_bytes(head[1:3], "big") in _TLS_VERSIONS:
            self._tls(f, at, end)
        elif 53 in ports:
            size = f.u16(at)
            f.keep(at, 2)
            self._dns(f, at + 2, min(end, at + 2 + size))
        elif 445 in ports and head[4:8] == b"\xfeSMB" and head[0] == 0:
            self._smb2(f, at)
        else:
            self._text(f, at, end)

    def udp(self, f: Frame, at: int, end: int, sport: int, dport: int, data: bytes, depth: int,
            peers: Tuple[bytes, bytes]) -> None:
        ports = (sport, dport)
        first = f.u8(at)
        if 53 in ports or 5353 in ports or 5355 in ports:
            self._dns(f, at, end)
        elif 67 in ports or 68 in ports:
            self._dhcp(f, at, end)
        elif 123 in ports:
            self._ntp(f, at, end)
        elif 500 in ports:
            self._ike(f, at)
        elif 4500 in ports:
            if f.get(at, 1) == b"\xff" and end - at == 1:
                f.keep(at, 1)  # NAT keep-alive
            elif f.get(at, 4) == b"\x00" * 4:
                f.keep(at, 4)
                self._ike(f, at + 4)
            else:
                f.keep(at, 8)  # ESP: SPI and sequence number
        elif not {1812, 1813, 1645, 1646, 3799}.isdisjoint(ports):
            self._radius(f, at, end)
        elif 4789 in ports:
            if f.u8(at) == 0x08:
                f.keep(at, 8)
                self._ethernet(f, at + 8, end, depth + 1) if depth < 8 else None
        elif 1985 in ports or 2029 in ports:
            self._hsrp(f, at)
        elif 1194 in ports:
            f.keep(at, 1)  # OpenVPN: message type
        elif first in (1, 2, 3, 4) and f.get(at + 1, 3) == b"\x00" * 3 and (
                end - at == {1: 148, 2: 92, 3: 64}.get(first) or first == 4 and (end - at) % 16 == 0):
            f.keep(at, 4)  # WireGuard: message type
        elif 443 in ports:
            self._quic(f, at)
        elif first >> 6 == 2 and ((peers[1], dport) in self._media or (peers[0], sport) in self._media):
            self._rtp(f, at)
        else:
            self._text(f, at, end)

    def _text(self, f: Frame, at: int, end: int) -> None:
        text = bytes(f.data[at:end])
        built = self._http(text) or self._sip(text)
        if built:
            f.put(at, built[:end - at])

    # -- names -------------------------------------------------------------
    def _dns(self, f: Frame, at: int, end: int) -> None:
        flags = f.u16(at + 2)
        counts = [f.u16(at + spot) for spot in (4, 6, 8, 10)]
        if flags >> 11 & 0xF > 6 or flags & 0x40 or counts[0] > 64 or \
                not 0 < sum(counts) < 2000:
            return  # something else on the DNS port
        f.keep(at, 12)
        spot = at + 12
        for _ in range(counts[0]):
            after = self._dns_name(f, spot, end)
            if f.u16(after + 2) & 0x7FFF not in _CLASSES:
                return
            f.keep(after, 4)
            spot = after + 4
        for _ in range(sum(counts[1:])):
            after = self._dns_name(f, spot, end)
            kind, size = f.u16(after), f.u16(after + 8)
            if kind != 41 and f.u16(after + 2) & 0x7FFF not in _CLASSES:
                return
            f.keep(after, 10)
            data = after + 10
            if data + size > end:
                return
            f.put(data, b"\x00" * size)
            if kind == 1 and size == 4:
                f.put(data, self.map.ipv4(f.get(data, 4)))
            elif kind == 28 and size == 16:
                f.put(data, self.map.ipv6(f.get(data, 16)))
            elif kind in (2, 5, 12, 39):
                self._dns_name(f, data, data + size)
            elif kind == 15:
                f.keep(data, 2)
                self._dns_name(f, data + 2, data + size)
            elif kind == 33:
                f.keep(data, 6)
                self._dns_name(f, data + 6, data + size)
            elif kind == 6:
                tail = self._dns_name(f, self._dns_name(f, data, data + size), data + size)
                f.keep(tail, min(20, data + size - tail))
            spot = data + size

    def _dns_name(self, f: Frame, at: int, end: int) -> int:
        """Write the replacement of a name in place; returns what follows it."""
        parts: List[bytes] = []
        starts: List[int] = []
        spot = at
        complete = False
        while True:
            if spot >= end:
                raise IndexError
            size = f.u8(spot)
            if size == 0:
                complete = True
                tail, width = spot, 1
                break
            if size & 0xC0 == 0xC0:
                tail, width = spot, 2
                break
            if size & 0xC0 or spot + 1 + size > end:
                raise ValueError("bad DNS name")
            parts.append(f.get(spot + 1, size))
            starts.append(spot)
            spot += 1 + size
        for start, part in zip(starts, self.map.labels(parts, complete)):
            f.put(start, bytes([len(part)]) + part)
        f.keep(tail, width)
        return tail + width

    # -- TLS ---------------------------------------------------------------
    def _tls(self, f: Frame, at: int, end: int) -> None:
        while at + 5 <= end:
            kind, version, size = f.u8(at), f.u16(at + 1), f.u16(at + 3)
            if kind not in (20, 21, 22, 23) or version not in _TLS_VERSIONS or size > 0x4800:
                return
            f.keep(at, 5)
            body, limit = at + 5, min(end, at + 5 + size)
            if kind == 20 and size == 1 or kind == 21 and size == 2:
                f.keep(body, size)  # an alert in clear; an encrypted one is longer
            elif kind == 22:
                self.guarded(self._handshake, f, body, limit)
            at += 5 + size

    def _handshake(self, f: Frame, at: int, end: int) -> None:
        while at + 4 <= end:
            kind, size = f.u8(at), int.from_bytes(f.get(at + 1, 3), "big")
            # An encrypted message has a random type and length: not copied.
            if kind not in (0, 1, 2, 4, 11, 12, 13, 14, 15, 16, 20, 22) or size > 0x20000 or \
                    kind in (0, 14) and size:
                return
            if kind in (1, 2) and f.u16(at + 4) not in _TLS_VERSIONS:
                return
            f.keep(at, 4)
            if kind in (1, 2):
                self.guarded(self._hello, f, kind, at + 4, min(end, at + 4 + size))
            at += 4 + size

    def _hello(self, f: Frame, kind: int, at: int, end: int) -> None:
        f.keep(at, 2)
        random = f.get(at + 2, 32)
        f.put(at + 2, random if random == _HELLO_RETRY else b"\x00" * 32)
        spot = at + 34
        size = f.u8(spot)
        if size > 32:
            return
        f.keep(spot, 1)
        f.put(spot + 1, b"\x00" * size)  # session id
        spot += 1 + size
        if kind == 1:
            size = f.u16(spot)
            if spot + 2 + size > end:
                return
            f.keep(spot, 2 + size)
            spot += 2 + size
            f.keep(spot, 1 + f.u8(spot))
            spot += 1 + f.u8(spot)
        else:
            f.keep(spot, 3)
            spot += 3
        f.keep(spot, 2)
        limit = min(end, spot + 2 + f.u16(spot))
        spot += 2
        while spot + 4 <= limit:
            code, size = f.u16(spot), f.u16(spot + 2)
            if spot + 4 + size > limit:
                return
            f.keep(spot, 4)
            data = spot + 4
            f.put(data, b"\x00" * size)
            if code == 0 and size > 5 and f.u8(data + 2) == 0:
                name = f.get(data + 5, f.u16(data + 3))
                if len(name) == size - 5:
                    f.keep(data, 5)
                    f.put(data + 5, self.map.name(name))
            elif code == 16 and size > 2:
                self._alpn(f, data, size)
            elif code == 51:
                self._key_share(f, kind, data, size)
            elif code == 0xFF01:
                f.keep(data, 1 if size == 1 else 0)
            elif code in _PLAIN_EXTENSIONS:
                f.keep(data, size)
            spot = data + size

    def _alpn(self, f: Frame, at: int, size: int) -> None:
        f.keep(at, 2)
        spot = at + 2
        while spot < at + size:
            length = f.u8(spot)
            name = f.get(spot + 1, length)
            f.keep(spot, 1)
            f.put(spot + 1, name if name in _ALPN else self.map.label(name))
            spot += 1 + length

    def _key_share(self, f: Frame, kind: int, at: int, size: int) -> None:
        """Groups and lengths; the public keys stay as zeros."""
        if kind == 2:
            f.keep(at, min(size, 4))
            return
        f.keep(at, 2)
        spot = at + 2
        while spot + 4 <= at + size:
            f.keep(spot, 4)
            spot += 4 + f.u16(spot + 2)

    def _quic(self, f: Frame, at: int) -> None:
        """Long header without connection ids: they derive the keys that open
        the first packets, where the server name travels."""
        if f.u8(at) & 0xC0 == 0xC0 and f.get(at + 1, 4) in (
                b"\x00\x00\x00\x00", b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf"):
            f.keep(at, 5)
            f.put(at + 5, b"\x00\x00")

    # -- text protocols ----------------------------------------------------
    def _host(self, host: bytes) -> bytes:
        name, colon, port = host.strip().partition(b":")
        if not port.isdigit():
            colon = port = b""
        try:
            return ipaddress.IPv4Address(self.map.ipv4(
                ipaddress.IPv4Address(name.decode("ascii")).packed)).exploded.encode() + colon + port
        except ValueError:
            return self.map.identity(name) + colon + port

    def _path(self, uri: bytes) -> bytes:
        """Equal paths stay equal; only the proxy autoconfiguration keeps its name."""
        if uri == b"/" or uri == b"/wpad.dat":
            return uri
        kind = b".pac" if uri.endswith(b".pac") else b""
        return b"/" + self.map.text_token(b"uri", uri[1:len(uri) - len(kind)], 8) + kind

    def _http(self, text: bytes) -> Optional[bytes]:
        request = _HTTP_REQUEST.match(text)
        if request:
            method, uri, version = request.groups()
            head = text[:text.find(b"\r\n\r\n") + 2] if b"\r\n\r\n" in text else text
            host = _HOST.search(head)
            line = method + b" " + self._path(uri) + b" HTTP/" + version + b"\r\n"
            name = b"Host: " + self._host(host.group(1)) + b"\r\n" if host else b""
            # An address may take more characters than the one it replaces.
            return line + (name if len(line + name) + 2 <= len(text) else b"") + b"\r\n"
        response = _HTTP_RESPONSE.match(text)
        if response:
            reason = http.client.responses.get(int(response.group(2)), "Status").encode()
            return b"HTTP/%s %s %s\r\n\r\n" % (response.group(1), response.group(2), reason)
        return None

    def _sip(self, text: bytes) -> Optional[bytes]:
        request, response = _SIP_REQUEST.match(text), _SIP_RESPONSE.match(text)
        if request:
            built = request.group(1) + b" sip:x SIP/2.0\r\n"
        elif response:
            built = b"SIP/2.0 " + response.group(1) + b" Status\r\n"
        else:
            return None
        head, _, body = text.partition(b"\r\n\r\n")
        head += b"\r\n"
        call, cseq = _SIP_CALL_ID.search(head), _SIP_CSEQ.search(head)
        if call:
            built += b"Call-ID: " + self.map.token(b"call", call.group(1).strip(), 6).hex().encode() + b"\r\n"
        if cseq:
            built += b"CSeq: " + cseq.group(1) + b" " + cseq.group(2).upper() + b"\r\n"
        media = self._sdp(body)
        if media:
            built += b"Content-Type: application/sdp\r\n\r\n" + media
        else:
            built += b"\r\n"
        return built

    def _sdp(self, body: bytes) -> bytes:
        """Address, port and codec of each audio or video stream, and nothing else."""
        if not body.startswith(b"v=0"):
            return b""
        session: Optional[Tuple[bytes, bytes]] = None
        streams: List[dict] = []
        for line in body.split(b"\n"):
            line = line.rstrip(b"\r")
            address = _SDP_ADDRESS.match(line)
            media = _SDP_MEDIA.match(line)
            if address:
                try:
                    packed = ipaddress.ip_address(address.group(2).decode()).packed
                except ValueError:
                    continue
                if streams:
                    streams[-1]["at"] = (address.group(1), packed)
                else:
                    session = (address.group(1), packed)
            elif line.startswith(b"m="):
                streams.append({"line": media, "at": session, "codecs": []})
            elif streams and line.startswith(b"a=rtpmap:"):
                codec = _SDP_CODEC.match(line)
                if codec:
                    streams[-1]["codecs"].append(b"a=rtpmap:%s %s/%s\r\n" % codec.groups())
        out = b""
        for stream in streams[:8]:
            line, at = stream["line"], stream["at"]
            if line is None or at is None:
                continue
            family, packed = at
            port = int(line.group(2))
            if len(self._media) < _MAX_MEDIA:
                self._media.add((packed, port))
            mapped = self.map.ipv4(packed) if len(packed) == 4 else self.map.ipv6(packed)
            out += b"m=%s %d %s%s\r\nc=IN IP%s %s\r\n" % (
                line.group(1), port, line.group(3), line.group(4), family,
                str(ipaddress.ip_address(mapped)).encode())
            out += b"".join(stream["codecs"][:8])
        return b"v=0\r\n" + out if out else b""

    def _rtp(self, f: Frame, at: int) -> None:
        # Version and marker/type, sequence, timestamp, source. The padding,
        # extension and contributor flags announce bytes that are not copied.
        f.put(at, b"\x80")
        f.keep(at + 1, 11)

    # -- infrastructure ----------------------------------------------------
    def _addresses(self, value: bytes) -> Optional[bytes]:
        if not value or len(value) % 4:
            return None
        return b"".join(self.map.ipv4(value[i:i + 4]) for i in range(0, len(value), 4))

    def _client_id(self, value: bytes) -> Optional[bytes]:
        return b"\x01" + self.map.mac(value[1:]) if len(value) == 7 and value[0] == 1 else None

    def _dhcp(self, f: Frame, at: int, end: int) -> None:
        if f.u8(at) not in (1, 2) or f.get(at + 236, 4) != b"\x63\x82\x53\x63":
            return
        f.keep(at, 12)
        for spot in range(at + 12, at + 28, 4):
            f.put(spot, self.map.ipv4(f.get(spot, 4)))
        if f.get(at + 1, 2) == b"\x01\x06":
            f.put(at + 28, self.map.mac(f.get(at + 28, 6)))
        f.put(at + 34, b"\x00" * 202)  # padding, server name and boot file
        out = bytearray(b"\x63\x82\x53\x63")
        spot = at + 240
        while spot < end:
            code = f.u8(spot)
            if code == 0:
                spot += 1
                continue
            if code == 255:
                break
            value = f.get(spot + 2, f.u8(spot + 1))
            spot += 2 + len(value)
            handler = self._dhcp_options.get(code)
            new = handler(value) if handler else None
            if new:
                out += bytes([code, len(new)]) + new
        f.put(at + 236, bytes(out) + b"\xff")

    def _ntp(self, f: Frame, at: int, end: int) -> None:
        if end - at < 48 or not 1 <= f.u8(at) & 7 <= 5 or f.u8(at + 1) > 16:
            return
        f.keep(at, 12)
        source, stratum = f.get(at + 12, 4), f.u8(at + 1)
        if stratum >= 2:  # the address of its own server
            source = self.map.ipv4(source)
        elif source not in (_KISS_CODES if stratum == 0 else _CLOCKS):
            source = b"\x00" * 4
        f.put(at + 12, source)
        f.keep(at + 16, 32)

    def _ike(self, f: Frame, at: int) -> None:
        if f.u8(at + 17) in (0x10, 0x20):
            f.keep(at, 28)

    def _smb2(self, f: Frame, at: int) -> None:
        f.keep(at, 4 + 20)  # length, signature, status, command, flags
        f.put(at + 24, b"\x00" * 4)
        f.keep(at + 28, 8)  # message number, to pair request and answer
        f.put(at + 36, b"\x00" * 32)  # tree, session and signature

    def _hsrp(self, f: Frame, at: int) -> None:
        if f.u8(at) == 0:
            f.keep(at, 8)
            f.put(at + 8, b"\x00" * 8)  # password
            f.put(at + 16, self.map.ipv4(f.get(at + 16, 4)))
        elif f.get(at, 2) == b"\x01\x28":
            f.keep(at, 8)
            f.put(at + 8, self.map.mac(f.get(at + 8, 6)))
            f.keep(at + 14, 12)
            if f.u8(at + 5) == 4:
                f.put(at + 26, self.map.ipv4(f.get(at + 26, 4)) + b"\x00" * 12)
            else:
                f.put(at + 26, self.map.ipv6(f.get(at + 26, 16)))

    # -- access control ----------------------------------------------------
    def eapol(self, f: Frame, at: int, end: int, depth: int) -> None:
        kind, size = f.u8(at + 1), f.u16(at + 2)
        f.keep(at, 4)
        body = at + 4
        if kind == 0:
            f.put(body, self._eap(f.data[body:min(end, body + size)]))
        elif kind == 3 and f.u8(body) in (2, 254) and size >= 95:
            f.keep(body, 13)  # descriptor, key information, length and counter
            f.put(body + 13, b"\x00" * 80)  # nonce, IV, RSC, MIC
            f.keep(body + 93, 2)

    @staticmethod
    def _eap(packet: bytes) -> bytes:
        """Code, id, length and method; the rest as zeros."""
        shown = 0
        if len(packet) >= 4 and packet[0] in (1, 2, 3, 4):
            shown = 4
            if packet[0] in (1, 2) and len(packet) > 4:
                shown = len(packet) if packet[4] == 3 and len(packet) <= 16 else 5
        return packet[:shown] + b"\x00" * (len(packet) - shown)

    def _radius(self, f: Frame, at: int, end: int) -> None:
        code, size = f.u8(at), f.u16(at + 2)
        if not (1 <= code <= 5 or code in (11, 12, 13) or 40 <= code <= 45) or not 20 <= size <= 4096:
            return
        out = bytearray()
        spot, limit = at + 20, min(end, at + size)
        first_eap = True
        while spot + 2 <= limit:
            kind, length = f.u8(spot), f.u8(spot + 1)
            if length < 2 or spot + length > limit:
                break
            value = f.get(spot + 2, length - 2)
            spot += length
            new: Optional[bytes] = None
            if kind in (1, 31):  # User-Name, Calling-Station-Id
                new = self.map.identity(value)
            elif kind in (4, 8) and len(value) == 4:  # NAS and client address
                new = self.map.ipv4(value)
            elif kind in (5, 6, 7, 27, 28, 40, 49, 61, 101) and len(value) == 4:
                new = value  # port, service, timeouts, accounting status, error cause
            elif kind == 79:
                new = self._eap(value) if first_eap else b"\x00" * len(value)
                first_eap = False
            elif kind == 80 and len(value) == 16:
                new = b"\x00" * 16  # only that it was there
            if new is not None:
                out += bytes([kind, len(new) + 2]) + new
        # With the real authenticators the shared secret could be attacked offline.
        f.keep(at, 2)
        f.put(at + 2, (20 + len(out)).to_bytes(2, "big"))
        f.put(at + 4, self.map.token(b"radius", f.get(at + 4, 16), 16))
        f.put(at + 20, bytes(out))
