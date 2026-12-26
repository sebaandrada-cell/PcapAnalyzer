"""A copy of a capture that can be shared: addresses and names replaced, contents left out.

The output starts empty and only receives what the code below recognises and
rebuilds, field by field. Anything else (payloads, unknown protocols, unknown
options, file comments, name tables, TLS keys) is never written, so a protocol
nobody thought of is left out instead of leaking.

Each packet keeps its position in the file, its time and its original length.
What is left out at the end of a packet is cut, exactly as a capture taken with
a byte limit per packet; what is left out in the middle is written as zeros.

Replacements are random and only live while the file is written: the same
address or name always becomes the same replacement within one file, two files
never share them, and there is no key to undo them.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict

from .. import config
from ..tshark import TsharkTimeoutError
from .capture_io import CaptureFormatError, CaptureWriter, Marker, Packet, read_capture
from .mapping import Mapper, TooManyAddresses
from .packets import ETHERNET, SUPPORTED_LINK_TYPES, Anonymizer

__all__ = ["AnonymizeError", "AnonymizeResult", "CaptureFormatError", "anonymize_capture"]


class AnonymizeError(Exception):
    """The capture cannot be anonymised. Carries the message in both languages."""

    def __init__(self, es: str, en: str) -> None:
        super().__init__(en)
        self.es = es
        self.en = en


@dataclass
class AnonymizeResult:
    packets: int = 0
    blanked: int = 0  # link type not supported: only time and length are kept
    cut_short: bool = False  # the original ends in the middle of a packet


def anonymize_capture(source: str, target: str) -> AnonymizeResult:
    """Write the anonymised copy of ``source`` (pcap or pcapng, plain or gzip) to ``target``."""
    deadline = time.monotonic() + config.TSHARK_TIMEOUT_S
    result = AnonymizeResult()
    anonymizer = Anonymizer(Mapper())
    interfaces: Dict[int, int] = {}
    with open(target, "wb") as handle:
        writer = CaptureWriter(handle)
        reader = read_capture(source)
        for item in reader:
            if isinstance(item, Marker):
                writer.marker(item)
                continue
            assert isinstance(item, Packet)
            result.packets += 1
            if result.packets % 2048 == 0 and time.monotonic() > deadline:
                raise TsharkTimeoutError("anonymize")
            if item.link_type in SUPPORTED_LINK_TYPES:
                try:
                    data = anonymizer.packet(item.link_type, item.data)
                except TooManyAddresses as exc:
                    raise AnonymizeError(
                        "La captura tiene demasiadas direcciones distintas para anonimizarla. "
                        "Recórtala y vuelve a probar.",
                        "The capture has too many different addresses to anonymise. "
                        "Trim it and try again.",
                    ) from exc
            else:
                data = b""
                result.blanked += 1
            # Wireshark stops reading at an empty packet of most link types; an
            # empty Ethernet one keeps its place in the list.
            link_type = item.link_type if data else ETHERNET
            interface = interfaces.get(link_type)
            if interface is None:
                interface = interfaces[link_type] = writer.interface(link_type)
            writer.packet(interface, item.time_ns, data, item.length)
        result.cut_short = reader.cut_short
    if result.packets == 0:
        raise AnonymizeError("La captura no tiene paquetes.", "The capture has no packets.")
    if result.blanked == result.packets:
        raise AnonymizeError(
            "Este tipo de captura no se puede anonimizar todavía. Se admiten Ethernet, IP sin "
            "cabecera de enlace, la interfaz «any» de Linux, loopback y Wi-Fi en modo monitor.",
            "This kind of capture cannot be anonymised yet. Supported: Ethernet, raw IP, the "
            "Linux \"any\" interface, loopback and Wi-Fi in monitor mode.",
        )
    return result
