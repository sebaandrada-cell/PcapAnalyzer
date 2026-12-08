"""A pcapng saved by Wireshark 4.4+ starts with a custom block (PEN 32622)
that tshark shows as frame 1 with no timestamp. Read as 1970-01-01 it made
a 3-minute capture from the owner's Mac last 499076 hours."""
from __future__ import annotations

import struct

import pytest

from app.analysis import analyze_pcap, engine
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, dns_query, udp

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

START = 1796675316.1


def _block(block_type: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _write_pcapng(path: str, frames) -> None:
    """Section header, one Ethernet interface, a Wireshark custom block, then
    the frames as enhanced packet blocks."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _block(1, struct.pack("<HHI", 1, 0, 65535))
    # Wireshark 5.0 parses the custom data as an entry (type, length, data);
    # an entry type it does not know is still shown as a record.
    entry = b"custom-block"
    out += _block(0x00000BAD, struct.pack("<III", 32622, 0x7F00, len(entry)) + entry)
    for ts, frame in frames:
        usec = int(round(ts * 1_000_000))
        out += _block(6, struct.pack("<IIIII", 0, usec >> 32, usec & 0xFFFFFFFF,
                                     len(frame), len(frame)) + frame)
    with open(path, "wb") as fh:
        fh.write(out)


def _frame(ip_packet: bytes) -> bytes:
    return MAC_B + MAC_A + b"\x08\x00" + ip_packet


@needs_tshark
def test_custom_block_does_not_stretch_the_capture(tmp_path):
    frames = [(START + i * 30.0, _frame(udp("192.168.1.10", "192.168.1.1", 53000 + i, 53,
                                              dns_query(i, "example.test"))))
              for i in range(7)]
    pcap = tmp_path / "t.pcapng"
    _write_pcapng(str(pcap), frames)

    result = analyze_pcap(tshark_path=find_tshark(), pcap_path=str(pcap),
                          original_filename="t.pcapng", size_bytes=pcap.stat().st_size)

    summary = result.summary
    assert summary.packets == 8  # the block is still counted and listed
    assert summary.start_time_epoch == pytest.approx(START)
    assert summary.duration_seconds == pytest.approx(180.0)
    assert [row.time for row in result.packet_list.rows[:2]] == [0.0, 0.0]


def _record(number: int, ts: str, protocols: str) -> dict:
    return {"frame_number": [str(number)], "frame_time_epoch": [ts] if ts else [],
            "frame_len": ["64"], "frame_protocols": [protocols]}


@pytest.mark.parametrize("ts, protocols", [("", "data"), ("0.000000000", "pcapng")])
def test_record_without_time_is_left_out_of_the_time_span(monkeypatch, ts, protocols):
    packets = [_record(1, ts, protocols),
               _record(2, "100.5", "eth:ethertype:ip:udp"),
               _record(3, ts, protocols),
               _record(4, "160.5", "eth:ethertype:ip:udp")]
    monkeypatch.setattr(engine, "iter_packets", lambda *a, **k: iter(packets))
    monkeypatch.setattr(engine, "tshark_version", lambda path: "test")

    result = engine.analyze_pcap("tshark", "x.pcapng", "x.pcapng", 1)

    assert result.summary.packets == 4
    assert result.summary.start_time_epoch == 100.5
    assert result.summary.end_time_epoch == 160.5
    assert result.summary.duration_seconds == 60.0
    assert [row.time for row in result.packet_list.rows] == [0.0, 0.0, 0.0, 60.0]
