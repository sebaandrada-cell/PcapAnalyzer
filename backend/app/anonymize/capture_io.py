"""Minimal pcap/pcapng reader and pcapng writer for the anonymised export.

The reader yields packets and nothing else: comments, interface names, name
resolution blocks, embedded TLS keys and process information are skipped here
and never reach the rest of the code.
"""
from __future__ import annotations

import gzip
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator, List, Optional, Tuple, Union

MAX_PACKET_BYTES = 16 * 1024 * 1024
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1),
}
_SHB = 0x0A0D0D0A
_CUSTOM = (0x00000BAD, 0x40000BAD)


class CaptureFormatError(Exception):
    """The file is not a capture this reader understands."""


@dataclass
class Packet:
    link_type: int
    time_ns: int
    length: int  # on the wire
    data: bytes  # captured


@dataclass
class Marker:
    """A pcapng custom block: tshark gives it a frame number, so an empty one
    takes its place and the numbers of the packets do not change."""
    block_type: int
    enterprise: int


class read_capture:  # noqa: N801 - used as a function that also reports cut_short
    """Iterate over the packets of ``path``. ``cut_short`` is set at the end."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.cut_short = False

    def __iter__(self) -> Iterator[Union[Packet, Marker]]:
        with open(self.path, "rb") as probe:
            compressed = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if compressed else open
        with opener(self.path, "rb") as handle:  # type: ignore[operator]
            magic = handle.read(4)
            if magic in _PCAP_MAGICS:
                yield from self._pcap(handle, *_PCAP_MAGICS[magic])
            elif magic == b"\x0a\x0d\x0d\x0a":
                yield from self._pcapng(handle)
            else:
                raise CaptureFormatError("unknown capture format")

    def _read(self, handle: BinaryIO, size: int) -> Optional[bytes]:
        """Exactly ``size`` bytes, or None at the end of the file."""
        if size > MAX_PACKET_BYTES:
            raise CaptureFormatError("oversized record")
        data = handle.read(size)
        if len(data) == size:
            return data
        if data:
            self.cut_short = True
        return None

    def _pcap(self, handle: BinaryIO, order: str, unit_ns: int) -> Iterator[Packet]:
        header = self._read(handle, 20)
        if header is None:
            return
        # The upper bits of the field carry the FCS length, not the link type.
        link_type = struct.unpack(order + "I", header[16:20])[0] & 0xFFFF
        record = struct.Struct(order + "IIII")
        while True:
            head = self._read(handle, 16)
            if head is None:
                return
            seconds, fraction, captured, length = record.unpack(head)
            data = self._read(handle, captured)
            if data is None:
                self.cut_short = True
                return
            yield Packet(link_type, seconds * 10 ** 9 + fraction * unit_ns, max(length, captured), data)

    def _pcapng(self, handle: BinaryIO) -> Iterator[Union[Packet, Marker]]:
        order = "<"
        interfaces: List[Tuple[int, int, int, int]] = []  # link type, snaplen, ticks/s, offset
        last_ns = 0
        first = True
        while True:
            if first:
                raw_type: Optional[bytes] = b"\x0a\x0d\x0d\x0a"
                first = False
            else:
                raw_type = self._read(handle, 4)
            if raw_type is None:
                return
            raw_length = self._read(handle, 4)
            if raw_length is None:
                self.cut_short = True
                return
            if raw_type == b"\x0a\x0d\x0d\x0a":
                bom = self._read(handle, 4)
                if bom is None:
                    self.cut_short = True
                    return
                if bom == b"\x4d\x3c\x2b\x1a":
                    order = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    order = ">"
                else:
                    raise CaptureFormatError("bad pcapng section")
                interfaces = []
                consumed = 12
            else:
                consumed = 8
            total = struct.unpack(order + "I", raw_length)[0]
            if total % 4 or total < consumed + 4:
                raise CaptureFormatError("bad pcapng block length")
            body = self._read(handle, total - consumed)
            if body is None:
                self.cut_short = True
                return
            body = body[:-4]
            block = struct.unpack(order + "I", raw_type)[0]
            try:
                if block == 1:
                    interfaces.append(_interface(order, body))
                elif block in (2, 6):
                    if block == 6:
                        index, high, low, captured, length = struct.unpack_from(order + "IIIII", body)
                    else:
                        index, _, high, low, captured, length = struct.unpack_from(order + "HHIIII", body)
                    link_type, _, ticks, offset = interfaces[index]
                    data = body[20:20 + captured]
                    if len(data) != captured:
                        raise CaptureFormatError("bad pcapng packet")
                    last_ns = (high << 32 | low) * 10 ** 9 // ticks + offset * 10 ** 9
                    yield Packet(link_type, last_ns, max(length, captured), data)
                elif block == 3:  # no time and no captured length of its own
                    length = struct.unpack_from(order + "I", body)[0]
                    link_type, snaplen, _, _ = interfaces[0]
                    captured = min(length, snaplen or length, len(body) - 4)
                    yield Packet(link_type, last_ns, length, body[4:4 + captured])
                elif block in _CUSTOM:
                    yield Marker(block, struct.unpack_from(order + "I", body)[0])
            except (struct.error, IndexError) as exc:
                raise CaptureFormatError("bad pcapng block") from exc


def _interface(order: str, body: bytes) -> Tuple[int, int, int, int]:
    link_type, _, snaplen = struct.unpack_from(order + "HHI", body)
    ticks, offset, at = 10 ** 6, 0, 8
    while at + 4 <= len(body):
        code, size = struct.unpack_from(order + "HH", body, at)
        value = body[at + 4:at + 4 + size]
        if code == 0:
            break
        if code == 9 and size == 1:  # if_tsresol
            ticks = 2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0]
        elif code == 14 and size == 8:  # if_tsoffset
            offset = struct.unpack(order + "q", value)[0]
        at += 4 + size + (-size % 4)
    return link_type, snaplen, ticks, offset


class CaptureWriter:
    """pcapng with nanosecond times and no options beyond the time resolution."""

    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle
        self._interfaces = 0
        self._block(_SHB, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))

    def _block(self, block_type: int, body: bytes) -> None:
        body += b"\x00" * (-len(body) % 4)
        total = struct.pack("<I", len(body) + 12)
        self._handle.write(struct.pack("<I", block_type) + total + body + total)

    def interface(self, link_type: int) -> int:
        self._block(1, struct.pack("<HHI", link_type, 0, 0) + struct.pack("<HHB3xHH", 9, 1, 9, 0, 0))
        self._interfaces += 1
        return self._interfaces - 1

    def packet(self, interface: int, time_ns: int, data: bytes, length: int) -> None:
        stamp = max(0, time_ns) & 0xFFFFFFFFFFFFFFFF
        self._block(6, struct.pack("<IIIII", interface, stamp >> 32, stamp & 0xFFFFFFFF,
                                   len(data), length) + data)

    def marker(self, marker: Marker) -> None:
        self._block(marker.block_type, struct.pack("<I", marker.enterprise))
