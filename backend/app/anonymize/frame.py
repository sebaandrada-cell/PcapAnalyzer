"""One packet being rebuilt: the original on one side, an empty copy on the other."""
from __future__ import annotations


class Frame:
    """Reads go to the original and raise IndexError past its end; writes go to
    the copy, which starts as zeros and is cut after the last byte written."""

    __slots__ = ("data", "out", "size", "high")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.size = len(data)
        self.out = bytearray(self.size)
        self.high = 0

    def u8(self, at: int) -> int:
        return self.data[at]

    def u16(self, at: int) -> int:
        if at + 2 > self.size:
            raise IndexError
        return self.data[at] << 8 | self.data[at + 1]

    def get(self, at: int, size: int) -> bytes:
        if size < 0 or at + size > self.size:
            raise IndexError
        return self.data[at:at + size]

    def put(self, at: int, value: bytes) -> None:
        """Write a replacement; what does not fit in the captured bytes is dropped."""
        end = min(at + len(value), self.size)
        if end > at:
            self.out[at:end] = value[:end - at]
            if end > self.high:
                self.high = end

    def keep(self, at: int, size: int) -> None:
        """Copy original bytes. Only for fields that cannot name anyone."""
        self.put(at, self.data[at:at + size])

    def result(self) -> bytes:
        return bytes(self.out[:self.high])


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071) of ``data``, which is not all zeros."""
    if len(data) % 2:
        data += b"\x00"
    return 0xFFFF - int.from_bytes(data, "big") % 0xFFFF & 0xFFFF
