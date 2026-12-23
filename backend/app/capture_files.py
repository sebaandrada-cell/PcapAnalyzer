"""Recognising capture files by their first bytes, and expanding .zst ones.

Shared by the upload endpoint (app/main.py) and the local MCP server
(app/mcp_tools.py). The magic check rejects an obviously wrong file (an image,
a PDF) before tshark ever parses it; tshark remains the authority on whether
the bytes are a real capture.
  - classic pcap, micro/nanosecond resolution, both endians
  - pcapng section header block
  - gzip: tshark reads .pcap.gz / .pcapng.gz natively (very common export)
  - zstd: Wireshark 5.0 can save captures compressed with Zstandard. Not every
    tshark build reads them (Ubuntu's 4.2 does not), so they are decompressed
    here and tshark gets a plain capture.
"""
from __future__ import annotations

import hashlib
import os
import tempfile

import zstandard

from . import config

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
    b"\x1f\x8b\x08\x00",  # gzip (deflate, no flags) — e.g. capture.pcap.gz
}

# gzip only pins the first two bytes + method; the 4th byte (flags) varies, so
# match on the 3-byte prefix for the gzip case.
GZIP_PREFIX = b"\x1f\x8b\x08"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def file_sha256(path: str) -> str:
    """SHA-256 of the file as it is on disk (compressed or not)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class CaptureFileError(Exception):
    """A file that is not a usable capture. Carries an HTTP-like status and
    the message in both languages; callers pick the language."""

    def __init__(self, status: int, es: str, en: str) -> None:
        super().__init__(en)
        self.status = status
        self.es = es
        self.en = en


def looks_like_capture(head: bytes) -> bool:
    return head[:4] in PCAP_MAGICS or head[:3] == GZIP_PREFIX or head[:4] == ZSTD_MAGIC


def decompress_zstd(path: str) -> str:
    """Expand a .zst capture into a new temp file holding a pcap or pcapng.

    The expanded size is capped like gzip's, and the result must start with a
    pcap/pcapng magic: a zstd file wrapping anything else is rejected. The
    caller deletes the returned file.
    """
    max_expanded = config.MAX_DECOMPRESSED_MB * 1024 * 1024
    out = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    try:
        expanded = 0
        head = b""
        try:
            with open(path, "rb") as compressed, \
                    zstandard.ZstdDecompressor().stream_reader(compressed, read_across_frames=True) as reader:
                while True:
                    chunk = reader.read(1024 * 1024)
                    if not chunk:
                        break
                    expanded += len(chunk)
                    if expanded > max_expanded:
                        raise CaptureFileError(
                            413,
                            "La captura zstd supera el máximo descomprimido de %d MB." % config.MAX_DECOMPRESSED_MB,
                            "The zstd capture exceeds the %d MB uncompressed maximum." % config.MAX_DECOMPRESSED_MB,
                        )
                    if len(head) < 4:
                        head += chunk[:4 - len(head)]
                    out.write(chunk)
        except zstandard.ZstdError as exc:
            raise CaptureFileError(
                400,
                "El archivo zstd no contiene una captura comprimida válida.",
                "The zstd file does not contain a valid compressed capture.",
            ) from exc
        # PCAP_MAGICS also lists gzip: a .gz inside a .zst is not accepted.
        if head[:4] not in PCAP_MAGICS or head[:3] == GZIP_PREFIX:
            raise CaptureFileError(
                400,
                "El archivo zstd no contiene una captura .pcap o .pcapng.",
                "The zstd file does not contain a .pcap or .pcapng capture.",
            )
        out.close()
        return out.name
    except Exception:
        out.close()
        os.unlink(out.name)
        raise
