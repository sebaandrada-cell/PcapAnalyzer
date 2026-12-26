"""802.11 frames captured in monitor mode.

Kept: radio measurements, frame types, flags, sequence numbers, reason and
status codes, channel load and the message number of each WPA handshake frame.
Never written: the network name (replaced), PMKIDs, nonces, MICs and key data,
which would allow an offline attack on the passphrase, and vendor elements,
where phones and printers announce their model and name.
"""
from __future__ import annotations

from typing import Callable

from .frame import Frame
from .mapping import Mapper

# Elements copied whole: rates, channel, country, load, capabilities, power.
_PLAIN_ELEMENTS = frozenset({1, 3, 7, 11, 32, 35, 42, 45, 50, 61, 191, 192})
_PLAIN_EXTENSIONS = frozenset({35, 36, 106, 108})  # HE and EHT capabilities and operation
_VENDOR_DATA = 1 << 28 | 1 << 30  # TLVs and vendor namespace of radiotap


def radiotap(f: Frame) -> int:
    """Copy the radio header and return where the frame starts."""
    size = f.get(2, 1)[0] | f.u8(3) << 8
    if size < 8 or size > f.size:
        raise IndexError
    at = 4
    clean = True
    while True:
        word = int.from_bytes(f.get(at, 4), "little")
        clean = clean and not word & _VENDOR_DATA
        at += 4
        if not word >> 31:
            break
    if clean and at <= size:
        f.keep(0, size)
    else:
        f.keep(0, 4)
        f.put(4, b"\x00" * (size - 4))
    return size


def frame(f: Frame, at: int, mapper: Mapper,
          ethertype: Callable[[Frame, int, int, int, int], None]) -> None:
    control, flags = f.u8(at), f.u8(at + 1)
    if control & 3:
        return
    f.keep(at, 4)
    kind, subtype = control >> 2 & 3, control >> 4

    def address(spot: int) -> None:
        f.put(spot, mapper.mac(f.get(spot, 6)))

    if kind == 3:
        return
    address(at + 4)
    if kind == 1:
        if subtype in (8, 9, 10, 11, 14, 15):  # the ones that name the transmitter
            address(at + 10)
        return
    address(at + 10)
    address(at + 16)
    f.keep(at + 22, 2)
    body = at + 24
    protected = flags & 0x40
    if kind == 0:
        if flags & 0x80:
            f.keep(body, 4)
            body += 4
        if not protected:
            _management(f, subtype, body, mapper)
        return
    if flags & 3 == 3:
        address(body)
        body += 6
    aggregated = False
    if subtype & 8:
        f.keep(body, 2)
        aggregated = bool(f.u8(body) & 0x80)
        body += 2
        if flags & 0x80:
            f.keep(body, 4)
            body += 4
    if protected or subtype & 4 or aggregated:
        return
    if f.get(body, 6) == b"\xaa\xaa\x03\x00\x00\x00":
        f.keep(body, 8)
        ethertype(f, f.u16(body + 6), body + 8, f.size, 0)


def _management(f: Frame, subtype: int, at: int, mapper: Mapper) -> None:
    if subtype == 0:
        f.keep(at, 4)
        _elements(f, at + 4, mapper)
    elif subtype in (1, 3):
        f.keep(at, 6)
        _elements(f, at + 6, mapper)
    elif subtype == 2:
        f.keep(at, 4)
        f.put(at + 4, mapper.mac(f.get(at + 4, 6)))
        _elements(f, at + 10, mapper)
    elif subtype == 4:
        _elements(f, at, mapper)
    elif subtype in (5, 8):
        f.put(at, b"\x00" * 8)  # uptime of the access point
        f.keep(at + 8, 4)
        _elements(f, at + 12, mapper)
    elif subtype in (10, 12):
        f.keep(at, 2)
    elif subtype == 11:
        f.keep(at, 6)
    elif subtype == 13:
        f.keep(at, 2)


def _elements(f: Frame, at: int, mapper: Mapper) -> None:
    """Rebuild the list with the known elements only, one after another."""
    out = bytearray()
    spot = at
    while spot + 2 <= f.size:
        code, size = f.u8(spot), f.u8(spot + 1)
        if spot + 2 + size > f.size:
            break
        value = f.get(spot + 2, size)
        spot += 2 + size
        if code == 0:
            # A hidden network announces no name, or one made of zeros.
            value = mapper.label(value) if value.strip(b"\x00") else value
        elif code == 48:
            value = _rsn(value)
        elif code not in _PLAIN_ELEMENTS and not (
                code == 255 and size and value[0] in _PLAIN_EXTENSIONS):
            continue
        out += bytes([code, len(value)]) + value
    f.put(at, bytes(out))


def _rsn(value: bytes) -> bytes:
    """Ciphers and authentication methods, without the PMKID list."""
    at = 6
    for _ in range(2):
        if at + 2 > len(value):
            return value[:at] if at <= len(value) else b""
        at += 2 + 4 * int.from_bytes(value[at:at + 2], "little")
    return value[:at + 2] if at + 2 <= len(value) else b""
