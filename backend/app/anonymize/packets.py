"""Link, network and transport layers of the anonymised copy.

Every function writes what it recognises into the frame and returns; a short or
malformed packet stops at the first field that is not there, keeping what was
already rebuilt. Checksums are recalculated for the new contents: the original
ones would give away 16 bits of what was replaced.
"""
from __future__ import annotations

from typing import Callable, Dict

from .frame import Frame, checksum
from .mapping import Mapper
from .payloads import Payloads
from . import wlan

ETHERNET, NULL, LOOP, RAW, SLL, SLL2, WIFI, RADIOTAP = 1, 0, 108, 101, 113, 276, 105, 127
RAW_TYPES = (12, 14, RAW, 228, 229)
SUPPORTED_LINK_TYPES = frozenset((ETHERNET, NULL, LOOP, SLL, SLL2, WIFI, RADIOTAP) + RAW_TYPES)
MAX_NESTING = 8  # tunnels inside tunnels


class Anonymizer:
    def __init__(self, mapper: Mapper) -> None:
        self.map = mapper
        self.payloads = Payloads(mapper, self.ethernet)
        self._ethertypes: Dict[int, Callable[[Frame, int, int, int], None]] = {
            0x0800: self.ipv4, 0x86DD: self.ipv6, 0x0806: self._arp,
            0x8100: self._vlan, 0x88A8: self._vlan, 0x9100: self._vlan,
            0x8863: self._pppoe_discovery, 0x8864: self._pppoe_session,
            0x8847: self._mpls, 0x8848: self._mpls, 0x888E: self.payloads.eapol,
        }

    def packet(self, link_type: int, data: bytes) -> bytes:
        f = Frame(data)
        try:
            if link_type == ETHERNET:
                self.ethernet(f, 0, f.size, 0)
            elif link_type in RAW_TYPES:
                self._ip(f, 0, f.size, 0)
            elif link_type in (NULL, LOOP):
                self._loopback(f)
            elif link_type == SLL:
                self._cooked(f)
            elif link_type == SLL2:
                self._cooked2(f)
            elif link_type == RADIOTAP:
                wlan.frame(f, wlan.radiotap(f), self.map, self.ethertype)
            elif link_type == WIFI:
                wlan.frame(f, 0, self.map, self.ethertype)
        except (IndexError, ValueError):
            pass  # shorter than its own headers say: what was rebuilt stays
        return f.result()

    # -- link --------------------------------------------------------------
    def ethernet(self, f: Frame, at: int, end: int, depth: int) -> None:
        f.put(at, self.map.mac(f.get(at, 6)))
        f.put(at + 6, self.map.mac(f.get(at + 6, 6)))
        kind = f.u16(at + 12)
        f.keep(at + 12, 2)
        if kind <= 1500:
            self._llc(f, at + 14, min(end, at + 14 + kind), depth)
        else:
            self.ethertype(f, kind, at + 14, end, depth)

    def ethertype(self, f: Frame, kind: int, at: int, end: int, depth: int) -> None:
        handler = self._ethertypes.get(kind)
        if handler is not None and depth < MAX_NESTING:
            handler(f, at, end, depth + 1)

    def _llc(self, f: Frame, at: int, end: int, depth: int) -> None:
        head = f.get(at, 3)
        if head == b"\x42\x42\x03":
            f.keep(at, 3)
            self._stp(f, at + 3)
        elif head == b"\xaa\xaa\x03" and f.get(at + 3, 3) == b"\x00\x00\x00":
            f.keep(at, 8)
            self.ethertype(f, f.u16(at + 6), at + 8, end, depth)

    def _stp(self, f: Frame, at: int) -> None:
        f.keep(at, 5)  # protocol, version, type, flags
        if f.u8(at + 3) == 0x80:
            return
        for bridge in (at + 5, at + 17):  # root and sending bridge: priority + MAC
            f.keep(bridge, 2)
            f.put(bridge + 2, self.map.mac(f.get(bridge + 2, 6)))
        f.keep(at + 13, 4)
        f.keep(at + 25, 10)

    def _vlan(self, f: Frame, at: int, end: int, depth: int) -> None:
        f.keep(at, 4)
        kind = f.u16(at + 2)
        if kind <= 1500:
            self._llc(f, at + 4, min(end, at + 4 + kind), depth)
        else:
            self.ethertype(f, kind, at + 4, end, depth)

    def _pppoe_discovery(self, f: Frame, at: int, end: int, depth: int) -> None:
        f.keep(at, 6)

    def _pppoe_session(self, f: Frame, at: int, end: int, depth: int) -> None:
        f.keep(at, 8)
        inner = {0x0021: self.ipv4, 0x0057: self.ipv6}.get(f.u16(at + 6))
        if inner is not None:
            inner(f, at + 8, end, depth)

    def _mpls(self, f: Frame, at: int, end: int, depth: int) -> None:
        for _ in range(16):
            f.keep(at, 4)
            bottom = f.u8(at + 2) & 1
            at += 4
            if bottom:
                self._ip(f, at, end, depth)
                return

    def _loopback(self, f: Frame) -> None:
        family = f.get(0, 4)
        value = min(int.from_bytes(family, "big"), int.from_bytes(family, "little"))
        if value in (2, 10, 24, 28, 30):
            f.keep(0, 4)
            self._ip(f, 4, f.size, 0)

    def _cooked(self, f: Frame) -> None:
        f.keep(0, 6)  # direction, hardware type, address length
        if f.u16(4) == 6:
            f.put(6, self.map.mac(f.get(6, 6)))
        f.keep(14, 2)
        self.ethertype(f, f.u16(14), 16, f.size, 0)

    def _cooked2(self, f: Frame) -> None:
        f.keep(0, 2)
        f.keep(4, 8)
        if f.u8(11) == 6:
            f.put(12, self.map.mac(f.get(12, 6)))
        f.put(19, b"\x00")
        self.ethertype(f, f.u16(0), 20, f.size, 0)

    def _arp(self, f: Frame, at: int, end: int, depth: int) -> None:
        if f.get(at, 6) != b"\x00\x01\x08\x00\x06\x04":
            return
        f.keep(at, 8)
        for base in (at + 8, at + 18):
            f.put(base, self.map.mac(f.get(base, 6)))
            f.put(base + 6, self.map.ipv4(f.get(base + 6, 4)))

    # -- network -----------------------------------------------------------
    def _ip(self, f: Frame, at: int, end: int, depth: int) -> None:
        version = f.u8(at) >> 4
        if version == 4:
            self.ipv4(f, at, end, depth)
        elif version == 6:
            self.ipv6(f, at, end, depth)

    def ipv4(self, f: Frame, at: int, end: int, depth: int, quoted: bool = False) -> None:
        first = f.u8(at)
        header = (first & 0x0F) * 4
        if first >> 4 != 4 or header < 20 or depth > MAX_NESTING:
            return
        src, dst = self.map.ipv4(f.get(at + 12, 4)), self.map.ipv4(f.get(at + 16, 4))
        f.keep(at, 10)
        f.put(at + 12, src)
        f.put(at + 16, dst)
        f.put(at + 20, b"\x01" * (header - 20))  # options may hold addresses: no-ops
        f.put(at + 10, checksum(bytes(f.out[at:at + header])).to_bytes(2, "big"))
        total = f.u16(at + 2)
        if total == 0:  # segmentation offload: the length is unknown to the capture
            total = end - at
        if total < header:
            return
        fragment = f.u16(at + 6)
        if fragment & 0x1FFF:
            return  # not the first fragment: only contents
        self._transport(f, f.u8(at + 9), at + header, min(end, at + total), total - header,
                        src, dst, depth, whole=not fragment & 0x2000, quoted=quoted)

    def ipv6(self, f: Frame, at: int, end: int, depth: int, quoted: bool = False) -> None:
        if f.u8(at) >> 4 != 6 or depth > MAX_NESTING:
            return
        src, dst = self.map.ipv6(f.get(at + 8, 16)), self.map.ipv6(f.get(at + 24, 16))
        f.keep(at, 8)
        f.put(at + 8, src)
        f.put(at + 24, dst)
        length = f.u16(at + 4) or end - at - 40
        kind, at = f.u8(at + 6), at + 40
        end = min(end, at + length)
        whole = True
        for _ in range(16):
            if kind in (0, 43, 60):  # hop-by-hop, routing, destination options
                size = (f.u8(at + 1) + 1) * 8
                f.keep(at, 2)
                f.put(at + 2, b"\x00" * (size - 2))
            elif kind == 44:
                size = 8
                f.keep(at, 8)
                offset = f.u16(at + 2)
                if offset & 0xFFF8:
                    return
                whole = not offset & 1
            else:
                break
            kind, at, length = f.u8(at), at + size, length - size
        self._transport(f, kind, at, end, length, src, dst, depth, whole, quoted)

    # -- transport ---------------------------------------------------------
    def _transport(self, f: Frame, proto: int, at: int, end: int, length: int, src: bytes,
                   dst: bytes, depth: int, whole: bool, quoted: bool) -> None:
        """``length`` is what the IP header says; ``whole`` is False for the first
        fragment of several, whose checksum covers bytes that are not here."""
        sums = whole and not quoted
        if proto == 6:
            self._tcp(f, at, end, length, src, dst, sums, quoted)
        elif proto == 17:
            self._udp(f, at, end, length, src, dst, depth, sums, whole, quoted)
        elif proto == 1:
            self._icmp(f, at, end, depth, sums, quoted)
        elif proto == 58:
            self._icmpv6(f, at, end, length, src, dst, depth, sums, quoted)
        elif proto == 50:
            f.keep(at, 8)  # SPI and sequence number
        elif proto == 51:
            f.keep(at, 12)
            size = (f.u8(at + 1) + 2) * 4
            f.put(at + 12, b"\x00" * (size - 12))
            self._transport(f, f.u8(at), at + size, end, length - size, src, dst, depth + 1,
                            whole, quoted) if depth < MAX_NESTING else None
        elif proto == 4 and not quoted:
            self.ipv4(f, at, end, depth + 1)
        elif proto == 41 and not quoted:
            self.ipv6(f, at, end, depth + 1)
        elif proto == 47 and not quoted:
            self._gre(f, at, end, depth)
        elif proto == 132:
            f.keep(at, 4)  # SCTP ports
        elif proto == 112 and not quoted:
            self._vrrp(f, at, end, len(src), src, dst, length)
        elif proto == 89 and not quoted:
            self._ospf(f, at, end, len(src), src, dst, length)

    def _sum(self, f: Frame, at: int, end: int, field: int, proto: int, length: int,
             src: bytes, dst: bytes) -> None:
        """Checksum with pseudo-header over the new contents (what was cut is zeros)."""
        f.put(field, b"\x00\x00")
        pseudo = src + dst + length.to_bytes(4, "big") + bytes([0, 0, 0, proto])
        value = checksum(pseudo + bytes(f.out[at:min(end, f.high)]))
        f.put(field, (value or 0xFFFF).to_bytes(2, "big"))

    def _tcp(self, f: Frame, at: int, end: int, length: int, src: bytes, dst: bytes,
             sums: bool, quoted: bool) -> None:
        f.keep(at, min(16, max(0, end - at)))  # ports, seq, ack, offset, flags, window
        if end - at < 20:
            return
        header = (f.u8(at + 12) >> 4) * 4
        if header < 20:
            return
        f.put(at + 16, b"\x00\x00")
        f.keep(at + 18, 2)
        self._tcp_options(f, at + 20, min(at + header, end))
        if not quoted and at + header < end:
            self.payloads.guarded(self.payloads.tcp, f, at + header, end,
                                  f.u16(at), f.u16(at + 2))
        if sums:
            self._sum(f, at, end, at + 16, 6, length, src, dst)

    def _tcp_options(self, f: Frame, at: int, end: int) -> None:
        f.put(at, b"\x01" * (end - at))
        while at < end:
            kind = f.u8(at)
            if kind == 0:
                f.put(at, b"\x00" * (end - at))
                return
            if kind == 1:
                at += 1
                continue
            if at + 1 >= end:
                return
            size = f.u8(at + 1)
            if size < 2 or at + size > end:
                return
            # MSS, window scale, SACK permitted, SACK, timestamps, user timeout.
            if (kind, size) in ((2, 4), (3, 3), (4, 2), (8, 10), (28, 4)) or \
                    (kind == 5 and size in (10, 18, 26, 34)):
                f.keep(at, size)
            at += size

    def _udp(self, f: Frame, at: int, end: int, length: int, src: bytes, dst: bytes, depth: int,
             sums: bool, whole: bool, quoted: bool) -> None:
        f.keep(at, 6)
        had_sum = f.u16(at + 6) != 0
        f.put(at + 6, b"\x00\x00")
        if quoted:
            return
        size = f.u16(at + 4)
        if whole and size >= 8:
            end = min(end, at + size)
        if at + 8 < end:
            self.payloads.guarded(self.payloads.udp, f, at + 8, end, f.u16(at), f.u16(at + 2),
                                  f.data, depth, self._peers(f, at, len(src)))
        if sums and had_sum:
            self._sum(f, at, end, at + 6, 17, length, src, dst)

    def _peers(self, f: Frame, at: int, size: int) -> tuple:
        """Original addresses of a datagram, to recognise announced RTP streams."""
        # The addresses end right before the transport header unless there are
        # options or extension headers; announced streams with those are cut.
        return bytes(f.data[at - 2 * size:at - size]), bytes(f.data[at - size:at])

    def _icmp(self, f: Frame, at: int, end: int, depth: int, sums: bool, quoted: bool) -> None:
        kind, code = f.u8(at), f.u8(at + 1)
        f.keep(at, 2)
        f.put(at + 2, b"\x00" * 6)
        if kind in (0, 8):
            f.keep(at + 4, 4)
        elif kind in (3, 4, 5, 11, 12) and not quoted:
            if kind == 3 and code == 4:
                f.keep(at + 6, 2)  # MTU of the next hop
            elif kind == 5:
                f.put(at + 4, self.map.ipv4(f.get(at + 4, 4)))
            elif kind == 12:
                f.keep(at + 4, 1)
            self._quote(self.ipv4, f, at + 8, end, depth)
        if sums:
            f.put(at + 2, checksum(bytes(f.out[at:min(end, f.high)])).to_bytes(2, "big"))

    def _quote(self, layer: Callable[..., None], f: Frame, at: int, end: int, depth: int) -> None:
        """The packet an ICMP error carries: headers only."""
        try:
            layer(f, at, end, depth + 1, quoted=True)
        except (IndexError, ValueError):
            pass  # routers quote as little as 8 bytes of the transport header

    def _icmpv6(self, f: Frame, at: int, end: int, length: int, src: bytes, dst: bytes,
                depth: int, sums: bool, quoted: bool) -> None:
        kind = f.u8(at)
        f.keep(at, 2)
        f.put(at + 2, b"\x00" * 6)
        try:
            if kind in (1, 2, 3, 4) and not quoted:
                if kind in (2, 4):
                    f.keep(at + 4, 4)
                self._quote(self.ipv6, f, at + 8, end, depth)
            elif kind in (128, 129):
                f.keep(at + 4, 4)
            elif not quoted:
                self._neighbor_discovery(f, kind, at, end)
        except (IndexError, ValueError):
            pass
        if sums:
            self._sum(f, at, end, at + 2, 58, length, src, dst)

    def _neighbor_discovery(self, f: Frame, kind: int, at: int, end: int) -> None:
        if kind in (130, 131, 132):  # multicast listener, version 1
            f.keep(at + 4, 4)
            f.put(at + 8, self.map.ipv6(f.get(at + 8, 16)))
            return
        if kind == 143:
            f.keep(at + 6, 2)
            spot = at + 8
            for _ in range(f.u16(at + 6)):
                sources, extra = f.u16(spot + 2), f.u8(spot + 1) * 4
                f.keep(spot, 4)
                for index in range(sources + 1):
                    f.put(spot + 4 + 16 * index, self.map.ipv6(f.get(spot + 4 + 16 * index, 16)))
                f.put(spot + 20 + 16 * sources, b"\x00" * extra)
                spot += 20 + 16 * sources + extra
            return
        if kind == 133:
            options = at + 8
        elif kind == 134:
            f.keep(at + 4, 12)
            options = at + 16
        elif kind in (135, 136, 137):
            f.keep(at + 4, 4)
            f.put(at + 8, self.map.ipv6(f.get(at + 8, 16)))
            options = at + 24
            if kind == 137:
                f.put(at + 24, self.map.ipv6(f.get(at + 24, 16)))
                options = at + 40
        else:
            return
        while options + 8 <= end:
            code, size = f.u8(options), f.u8(options + 1) * 8
            if size == 0:
                return
            f.keep(options, 2)
            f.put(options + 2, b"\x00" * (min(options + size, end) - options - 2))
            if code in (1, 2) and size == 8:
                f.put(options + 2, self.map.mac(f.get(options + 2, 6)))
            elif code == 3 and size == 32:
                f.keep(options + 2, 14)
                f.put(options + 16, self.map.ipv6(f.get(options + 16, 16)))
            elif code == 5 and size == 8:
                f.keep(options + 2, 6)
            elif code == 25:
                f.keep(options + 4, 4)
                for spot in range(options + 8, options + size - 15, 16):
                    f.put(spot, self.map.ipv6(f.get(spot, 16)))
            options += size

    def _gre(self, f: Frame, at: int, end: int, depth: int) -> None:
        flags, kind = f.u16(at), f.u16(at + 2)
        f.keep(at, 4)
        spot = at + 4
        summed = bool(flags & 0x8000)
        if summed:
            f.put(spot, b"\x00" * 4)
            spot += 4
        if flags & 0x2000:
            if flags & 7 == 1:
                f.keep(spot, 4)  # PPTP: length and call number
            else:
                f.put(spot, self.map.token(b"grekey", f.get(spot, 4), 4))
            spot += 4
        if flags & 0x1000:
            f.keep(spot, 4)
            spot += 4
        if flags & 7 == 1 and flags & 0x0080:
            f.keep(spot, 4)
            spot += 4
        try:
            if kind == 0x6558 and depth < MAX_NESTING:
                self.ethernet(f, spot, end, depth + 1)
            elif kind in (0x0800, 0x86DD):
                self.ethertype(f, kind, spot, end, depth)
        except (IndexError, ValueError):
            pass
        if summed:
            f.put(at + 4, checksum(bytes(f.out[at:min(end, f.high)])).to_bytes(2, "big"))

    # -- routing -----------------------------------------------------------
    def _vrrp(self, f: Frame, at: int, end: int, size: int, src: bytes, dst: bytes,
              length: int) -> None:
        f.keep(at, 6)  # version, group, priority, count, timers
        f.put(at + 6, b"\x00\x00")
        mapped = self.map.ipv4 if size == 4 else self.map.ipv6
        count = f.u8(at + 3)
        for index in range(count):
            f.put(at + 8 + index * size, mapped(f.get(at + 8 + index * size, size)))
        if f.u8(at) >> 4 == 3:
            self._sum(f, at, end, at + 6, 112, length, src, dst)
        else:
            f.put(at + 8 + count * size, b"\x00" * (end - at - 8 - count * size))  # password
            f.put(at + 6, checksum(bytes(f.out[at:min(end, f.high)])).to_bytes(2, "big"))

    def _ospf(self, f: Frame, at: int, end: int, size: int, src: bytes, dst: bytes,
              length: int) -> None:
        version, kind = f.u8(at), f.u8(at + 1)
        if version not in (2, 3):
            return
        f.keep(at, 4)
        f.put(at + 4, self.map.ipv4(f.get(at + 4, 4)))
        area = f.get(at + 8, 4)
        f.put(at + 8, area if area[:3] == b"\x00\x00\x00" else self.map.ipv4(area))
        body = at + 24
        if version == 2:
            f.put(at + 12, b"\x00\x00")
            f.keep(at + 14, 2)
            f.put(at + 16, b"\x00" * 8)  # password
            if kind == 1:
                f.keep(body, 12)
                for spot in range(body + 12, min(at + f.u16(at + 2), end) - 3, 4):
                    f.put(spot, self.map.ipv4(f.get(spot, 4)))
            elif kind == 2:
                f.keep(body, 8)
            elif kind == 4:
                f.keep(body, 4)
            if f.u16(at + 14) != 2:
                covered = bytes(f.out[at:at + 16]) + bytes(f.out[at + 24:min(end, f.high)])
                f.put(at + 12, checksum(covered).to_bytes(2, "big"))
        else:
            self._sum(f, at, end, at + 12, 89, length, src, dst)
