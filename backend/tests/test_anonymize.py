"""The anonymised copy of a capture (app/anonymize): what must never be in it,
what a diagnosis still needs from it, the endpoint and the command line."""
from __future__ import annotations

import gzip
import ipaddress
import os
import random
import struct
import subprocess

import pytest

from app import cli, config
from app.analysis import analyze_pcap
from app.analysis.topology import _scope
from app.anonymize import AnonymizeError, CaptureFormatError, anonymize_capture
from app.anonymize.capture_io import Marker, Packet, read_capture
from app.anonymize.mapping import Mapper
from app.tshark import TsharkTimeoutError, find_tshark
from tests.pcap_builder import (
    ACK, LINKTYPE_RADIOTAP, MAC_A, MAC_B, PSH, build_dhcp_packets, build_radius_packets,
    build_sample_packets, build_voip_packets, build_wifi_more_packets, build_wifi_packets, cdp, dns_query,
    dns_response, icmp_error, ipv4, lldp, tcp, tls_client_hello, udp, write_pcap,
)

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")
SECRET = b"TopSecretCanary"
IP_A, IP_B = "192.168.77.21", "203.0.113.9"


def eth(payload: bytes, kind: bytes = b"\x08\x00") -> bytes:
    return MAC_B + MAC_A + kind + payload


def anonymize(tmp_path, frames, linktype=1):
    """Anonymise frames; returns the packets of the copy and its raw bytes."""
    source, target = tmp_path / "in.pcap", tmp_path / "out.pcapng"
    write_pcap(str(source), [(1000.0 + i / 100, frame) for i, frame in enumerate(frames)], linktype)
    anonymize_capture(str(source), str(target))
    return [p for p in read_capture(str(target)) if isinstance(p, Packet)], target.read_bytes()


def fields(path, *names, display_filter=None):
    cmd = [TSHARK, "-n", "-r", str(path), "-T", "fields"]
    for name in names:
        cmd += ["-e", name]
    if display_filter:
        cmd += ["-Y", display_filter]
    out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    return [line.split("\t") for line in out.decode().splitlines()]


# -- what must never be there --------------------------------------------------
def http(text: bytes) -> bytes:
    return eth(tcp(IP_A, IP_B, 40000, 80, 1, 1, PSH | ACK, payload=text))


def sip(text: bytes) -> bytes:
    return eth(udp(IP_A, IP_B, 5060, 5060, text))


LEAKY = {
    "http headers": http(
        b"POST /" + SECRET + b"?u=" + SECRET + b" HTTP/1.1\r\nHost: " + SECRET + b".example\r\nCookie: " + SECRET
        + b"\r\nAuthorization: Basic " + SECRET + b"\r\n\r\npassword=" + SECRET),
    "http response": http(b"HTTP/1.1 200 " + SECRET + b"\r\nServer: " + SECRET + b"\r\n\r\n" + SECRET),
    "ftp": eth(tcp(IP_A, IP_B, 40000, 21, 1, 1, PSH | ACK, payload=b"PASS " + SECRET + b"\r\n")),
    "dns": eth(udp(IP_A, IP_B, 40000, 53, dns_query(7, SECRET.decode() + ".corp.es"))),
    "dns answer": eth(udp(IP_B, IP_A, 53, 40000, dns_response(7, SECRET.decode() + ".corp.es", "192.168.77.21"))),
    "dns txt": eth(udp(IP_B, IP_A, 53, 40000, struct.pack("!HHHHHH", 7, 0x8180, 0, 1, 0, 0) + b"\x01a\x00"
                       + struct.pack("!HHIH", 16, 1, 60, len(SECRET) + 1) + bytes([len(SECRET)]) + SECRET)),
    "tls sni": eth(tcp(IP_A, IP_B, 40000, 443, 1, 1, PSH | ACK, payload=tls_client_hello(SECRET.decode() + ".es"))),
    "tls data": eth(tcp(IP_A, IP_B, 40000, 443, 1, 1, PSH | ACK,
                        payload=b"\x17\x03\x03" + struct.pack("!H", len(SECRET)) + SECRET)),
    "sip": sip(b"INVITE sip:" + SECRET + b"@pbx SIP/2.0\r\nFrom: <sip:" + SECRET + b"@pbx>\r\nCall-ID: " + SECRET
               + b"\r\nCSeq: 1 INVITE\r\nX-Note: " + SECRET + b"\r\nContent-Type: application/sdp\r\n\r\nv=0\r\no="
               + SECRET + b" 1 1 IN IP4 192.168.77.21\r\ns=" + SECRET + b"\r\nc=IN IP4 192.168.77.21\r\n"
               b"m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 " + SECRET + b"/8000\r\na=crypto:1 " + SECRET + b"\r\n"),
    "lldp": lldp(MAC_A, MAC_B, SECRET.decode(), SECRET.decode(), SECRET.decode()),
    "cdp": cdp(MAC_A, SECRET.decode(), SECRET.decode()),
    "ping data": eth(ipv4(IP_A, IP_B, 1, b"\x08\x00\x00\x00\x00\x01\x00\x01" + SECRET)),
    "ip options": eth(b"\x4a" + ipv4(IP_A, IP_B, 6, b"")[1:20] + SECRET + b"\x00" * 5),
    "ethernet trailer": eth(udp(IP_A, IP_B, 1, 2, b"") + SECRET),
    "unknown ethertype": eth(SECRET, b"\x12\x34"),
    "unknown ip protocol": eth(ipv4(IP_A, IP_B, 200, SECRET)),
    "later fragment": eth(ipv4(IP_A, IP_B, 17, SECRET, flags_frag=0x2010)),
}


@pytest.mark.parametrize("name", LEAKY)
def test_contents_and_names_are_left_out(tmp_path, name):
    frame = LEAKY[name]
    assert SECRET in frame
    (packet,), raw = anonymize(tmp_path, [frame])
    lowered = raw.lower()
    for start in range(len(SECRET) - 4):
        assert SECRET[start:start + 5].lower() not in lowered
    for address in (IP_A, IP_B):
        assert address.encode() not in raw
        assert ipaddress.ip_address(address).packed not in packet.data
    assert MAC_A not in packet.data and MAC_B not in packet.data
    assert packet.length == len(frame) and len(packet.data) <= len(frame)


def test_text_on_any_port_does_not_get_through(tmp_path):
    """Whatever the port promises, contents that do not look like it are cut.
    Only NAT-T has no way to tell: 8 bytes there are the ESP header."""
    ports = [21, 25, 53, 67, 68, 80, 88, 110, 123, 137, 161, 389, 443, 445, 500, 514, 1194, 1645, 1812, 1985,
             2029, 3389, 3799, 4500, 4789, 5060, 5353, 5355, 51820, 60000]
    text = SECRET * 20
    for port in ports:
        for frame in (eth(udp(IP_A, IP_B, 50000, port, text)),
                      eth(tcp(IP_A, IP_B, 50000, port, 1, 1, PSH | ACK, payload=text))):
            _, raw = anonymize(tmp_path, [frame])
            allowed = 8 if port == 4500 else 3
            assert not any(text[i:i + allowed + 1] in raw for i in range(len(SECRET))), port


def test_random_bytes_never_break_it(tmp_path):
    rng = random.Random(7)
    base = [frame for _, frame in build_sample_packets() + build_voip_packets() + build_radius_packets()]
    frames = []
    for frame in base * 4:
        frame = bytearray(frame[:rng.randrange(len(frame) + 1)])
        for _ in range(min(len(frame), 4)):
            frame[rng.randrange(len(frame))] = rng.randrange(256)
        frames.append(bytes(frame))
    packets, _ = anonymize(tmp_path, frames)
    assert [p.length for p in packets] == [len(f) for f in frames]
    wifi = [f[:rng.randrange(len(f) + 1)] for _, f in build_wifi_more_packets()]
    assert len(anonymize(tmp_path, wifi, LINKTYPE_RADIOTAP)[0]) == len(wifi)


def _block(kind: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def _option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def test_pcapng_metadata_is_dropped_and_frame_numbers_stay(tmp_path):
    frame = eth(udp(IP_A, IP_B, 1, 2, b"x"))
    source, target = tmp_path / "in.pcapng", tmp_path / "out.pcapng"
    source.write_bytes(
        _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + _option(1, SECRET) + _option(4, SECRET))
        + _block(0xBAD, struct.pack("<I", 44) + SECRET)
        + _block(1, struct.pack("<HHI", 1, 0, 0) + _option(2, SECRET) + _option(9, b"\x09") + _option(11, SECRET))
        + _block(0xA, struct.pack("<II", 0x544C534B, len(SECRET)) + SECRET)      # TLS keys
        + _block(4, _option(1, b"\x01\x02\x03\x04" + SECRET + b"\x00") + _option(0, b""))  # names
        + _block(6, struct.pack("<IIIII", 0, 0, 1234567891, len(frame), 1500) + frame + b"\x00" * (-len(frame) % 4)
                 + _option(1, SECRET)))
    anonymize_capture(str(source), str(target))
    assert SECRET not in target.read_bytes()
    marker, packet = list(read_capture(str(target)))
    assert marker == Marker(0xBAD, 44)
    assert (packet.time_ns, packet.length) == (1234567891, 1500)
    if TSHARK:
        rows = [fields(path, "frame.number", "frame.len") for path in (source, target)]
        assert rows[0][-1] == rows[1][-1]


def test_wifi_name_and_key_material(tmp_path):
    frames = [frame for _, frame in build_wifi_packets() + build_wifi_more_packets()]
    packets, raw = anonymize(tmp_path, frames, LINKTYPE_RADIOTAP)
    assert len(packets) == len(frames)
    for mac in ("0200000000a1", "0200000000c1", "0200000000c2"):
        assert any(bytes.fromhex(mac) in frame for frame in frames)
        assert bytes.fromhex(mac) not in raw

    header = b"\x00\x00\x08\x00" + b"\x00" * 4
    beacon = header + b"\x80\x00\x00\x00" + b"\xff" * 6 + MAC_A * 2 + b"\x00\x00" + b"\x11" * 12
    rsn = bytes.fromhex("0100000fac040100000fac040100000fac020000") + b"\x01\x00" + SECRET + b"!"
    elements = b"\x00" + bytes([len(SECRET)]) + SECRET + b"\x03\x01\x06" + b"\x30" + bytes([len(rsn)]) + rsn \
        + b"\xdd" + bytes([len(SECRET)]) + SECRET
    key = header + b"\x08\x02\x00\x00" + MAC_B + MAC_A * 2 + b"\x00\x00" + bytes.fromhex("aaaa03000000888e") \
        + b"\x02\x03\x00\x6e\x02\x00\x8a\x00\x10" + b"\x00" * 8 + (SECRET * 8)[:80] + b"\x00\x0f" + SECRET
    (shown, message), raw = anonymize(tmp_path, [beacon + elements, key], LINKTYPE_RADIOTAP)
    assert SECRET not in raw and SECRET[:6] not in raw
    assert b"\x03\x01\x06" in shown.data  # channel
    assert message.data[-95:-90] == b"\x02\x00\x8a\x00\x10"  # which of the four messages it is


def test_radius_users_and_authenticators(tmp_path):
    from tests.pcap_builder import radius
    attrs = [(1, SECRET + b"@corp.es"), (2, SECRET + b"x"), (31, b"02-00-00-00-00-01"), (18, SECRET),
             (4, bytes([192, 168, 77, 21])), (80, b"\x99" * 16), (101, b"\x00\x00\x01\x93")]
    auth = b"0123456789abcdef"
    (packet,), raw = anonymize(tmp_path, [eth(udp(IP_A, IP_B, 1812, 1812, radius(3, 9, attrs, auth)))])
    assert SECRET[:6].lower() not in raw.lower() and auth not in raw and b"\x99" * 4 not in raw
    assert b"02-00-00-00-00-01" not in raw
    assert b"\x65\x06\x00\x00\x01\x93" in packet.data


# -- replacements --------------------------------------------------------------
def test_replacements_are_consistent_and_keep_the_kind_of_address():
    mapper = Mapper()

    def v4(text):
        return ipaddress.ip_address(mapper.ipv4(ipaddress.ip_address(text).packed))

    def v6(text):
        return ipaddress.ip_address(mapper.ipv6(ipaddress.ip_address(text).packed))

    assert v4("10.1.2.3") == v4("10.1.2.3")
    for text, network in (("10.1.2.3", "10.0.0.0/8"), ("172.20.1.1", "172.16.0.0/12"),
                          ("192.168.1.9", "192.168.0.0/16"), ("100.70.0.1", "100.64.0.0/10"),
                          ("8.8.8.8", "240.0.0.0/4")):
        assert v4(text) in ipaddress.ip_network(network)
    same = {ipaddress.ip_network("%s/24" % v4("192.168.5.%d" % n), strict=False) for n in range(256)}
    assert len(same) == 1
    assert len({v4("192.168.5.%d" % n) for n in range(256)}) == 256
    assert len({v4("192.168.%d.1" % n) for n in range(256)}) == 256
    assert str(v4("192.168.5.255")).endswith(".255") and str(v4("192.168.5.0")).endswith(".0")
    for text in ("0.0.0.0", "255.255.255.255", "127.0.0.1", "224.0.0.251", "239.255.255.250"):
        assert str(v4(text)) == text
    assert v6("fe80::1234").is_link_local and v6("fd00:1::1") in ipaddress.ip_network("fd00::/8")
    assert v6("2a00:1450::1") in ipaddress.ip_network("2001:db8::/32")
    assert str(v6("ff02::fb")) == "ff02::fb" and str(v6("ff1e::1234")) != "ff1e::1234"
    # Neighbour solicitation: the group still matches the address.
    host, group = v6("2a00::1:2:aabb:ccdd"), v6("ff02::1:ffbb:ccdd")
    assert host.packed[13:] == group.packed[13:] != b"\xbb\xcc\xdd"

    assert mapper.name(b"www.empresa.com").endswith(b".com")
    assert mapper.name(b"WWW.Empresa.com") == mapper.name(b"www.empresa.com")
    assert mapper.name(b"mail.empresa.com").split(b".")[1:] == mapper.name(b"www.empresa.com").split(b".")[1:]
    assert len(mapper.name(b"pc-juan.empresa.es")) == len(b"pc-juan.empresa.es")
    assert Mapper().ipv4(b"\x08\x08\x08\x08") != mapper.ipv4(b"\x08\x08\x08\x08") or \
        Mapper().mac(MAC_A) != mapper.mac(MAC_A)


def test_public_replacements_still_count_as_public():
    assert _scope("240.1.2.3") == _scope("2001:db8::1") == "public"
    assert _scope("255.255.255.255") is None and _scope("192.168.1.1") == "private"


def test_icmp_errors_quote_the_same_replacements(tmp_path):
    original = eth(udp(IP_A, IP_B, 40000, 9999, b""))
    error = eth(icmp_error("10.9.9.9", IP_A, 3, 3, IP_A, IP_B))
    (first, second), _ = anonymize(tmp_path, [original, error])
    assert second.data[14 + 28 + 12:14 + 28 + 20] == first.data[14 + 12:14 + 20]


# -- what the diagnosis still needs --------------------------------------------
@needs_tshark
@pytest.mark.parametrize("build, linktype", [
    (build_sample_packets, 1), (build_dhcp_packets, 1), (build_radius_packets, 1), (build_voip_packets, 1),
    (build_wifi_packets, LINKTYPE_RADIOTAP), (build_wifi_more_packets, LINKTYPE_RADIOTAP),
])
def test_the_copy_gives_the_same_findings(tmp_path, build, linktype):
    source, target = tmp_path / "in.pcap", tmp_path / "out.pcapng"
    write_pcap(str(source), build(), linktype)
    result = anonymize_capture(str(source), str(target))
    found = []
    for path in (source, target):
        analysis = analyze_pcap(TSHARK, str(path), "x.pcap", path.stat().st_size)
        found.append((analysis.summary.packets, analysis.summary.bytes, analysis.summary.duration_seconds,
                      sorted((issue.type, issue.severity) for issue in analysis.issues)))
    assert found[0] == found[1]
    assert found[0][3] and result.packets == found[0][0]


@needs_tshark
def test_checksums_are_right_for_the_new_contents(tmp_path):
    source, target = tmp_path / "in.pcap", tmp_path / "out.pcapng"
    write_pcap(str(source), build_sample_packets())
    anonymize_capture(str(source), str(target))
    cmd = [TSHARK, "-n", "-r", str(target), "-o", "ip.check_checksum:TRUE", "-Y", "ip.checksum.status == 0",
           "-T", "fields", "-e", "frame.number"]
    assert subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout == b""


# -- files ---------------------------------------------------------------------
def test_gzip_cut_short_and_unsupported_captures(tmp_path):
    source, target = tmp_path / "in.pcap", tmp_path / "out.pcapng"
    write_pcap(str(source), build_sample_packets())
    whole = anonymize_capture(str(source), str(target))
    packed = tmp_path / "in.pcap.gz"
    packed.write_bytes(gzip.compress(source.read_bytes()))
    assert anonymize_capture(str(packed), str(target)).packets == whole.packets

    source.write_bytes(source.read_bytes()[:-3])
    cut = anonymize_capture(str(source), str(target))
    assert cut.cut_short and cut.packets == whole.packets - 1

    write_pcap(str(source), [(1.0, SECRET)], linktype=147)
    with pytest.raises(AnonymizeError):
        anonymize_capture(str(source), str(target))
    assert SECRET not in target.read_bytes()
    write_pcap(str(source), [])
    if source.stat().st_size == 24:
        with pytest.raises(AnonymizeError):
            anonymize_capture(str(source), str(target))
    source.write_bytes(b"not a capture")
    with pytest.raises(CaptureFormatError):
        anonymize_capture(str(source), str(target))


def test_time_limit(tmp_path, monkeypatch):
    source = tmp_path / "in.pcap"
    write_pcap(str(source), [(1.0, eth(udp(IP_A, IP_B, 1, 2, b"")))] * 2048)
    monkeypatch.setattr(config, "TSHARK_TIMEOUT_S", -1)
    with pytest.raises(TsharkTimeoutError):
        anonymize_capture(str(source), str(tmp_path / "out.pcapng"))


def test_endpoint(tmp_path, client, sample_pcap, monkeypatch):
    folder = tmp_path / "tmp"
    folder.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(folder))
    response = client.post("/anonymize", files={"file": ("ACME-Madrid.pcap", sample_pcap.read_bytes())})
    assert response.status_code == 200, response.text
    assert response.content[:4] == b"\x0a\x0d\x0d\x0a"
    assert int(response.headers["x-capture-packets"]) > 0 and response.headers["x-capture-blanked"] == "0"
    assert "ACME" not in response.headers["content-disposition"]
    assert response.headers["cache-control"] == "no-store"
    broken = client.post("/anonymize", files={"file": ("a.pcap", sample_pcap.read_bytes()[:24])},
                         headers={"Accept-Language": "en"})
    assert broken.status_code == 422 and broken.json()["detail"] == "The capture has no packets."
    truncated_gzip = gzip.compress(sample_pcap.read_bytes())[:200]
    assert client.post("/anonymize", files={"file": ("a.gz", truncated_gzip)}).status_code == 400
    assert client.post("/anonymize", files={"file": ("a.pcap", b"nope")}).status_code == 400
    assert client.post("/anonymize", files={"file": ("a", b"x")},
                       headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert os.listdir(folder) == []  # neither the upload nor the copy is left behind


def test_command_line(tmp_path, sample_pcap, capsys):
    target = tmp_path / "clean.pcapng"
    assert cli.main(["anonymize", str(sample_pcap), "-o", str(target), "--lang", "es"]) == cli.EXIT_OK
    assert "Reduce el riesgo" in capsys.readouterr().out
    before = target.read_bytes()
    assert cli.main(["anonymize", str(sample_pcap), "-o", str(target)]) == cli.EXIT_ERROR
    assert "already exists" in capsys.readouterr().err
    assert target.read_bytes() == before
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(sample_pcap.read_bytes()[:24])
    failed = tmp_path / "failed.pcapng"
    assert cli.main(["anonymize", str(empty), "-o", str(failed)]) == cli.EXIT_ERROR
    assert not failed.exists()
