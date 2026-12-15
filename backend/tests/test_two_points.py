"""Two capture points of the same traffic: where packets are lost (POST /compare-points)."""
from __future__ import annotations

import pytest
from app.analysis.two_points import compare_points
from app.tshark import find_tshark
from tests.pcap_builder import ACK, MAC_A, MAC_B, PSH, SYN, ipv4, mss_option, tcp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

CLIENT, SERVER, BLOCKED = "10.1.1.5", "10.2.0.8", "10.2.0.9"
NAT_IP = "198.51.100.1"


def _seg(src, dst, sport, dport, seq, ack, flags, *, ip_id, ttl=64, payload=b"", mss=None):
    """TCP segment with a chosen IP ID and TTL (pcap_builder.tcp fixes both)."""
    raw = tcp(src, dst, sport, dport, seq, ack, flags, payload=payload,
              options=mss_option(mss) if mss else b"")
    return MAC_B + MAC_A + b"\x08\x00" + ipv4(src, dst, 6, raw[20:], ip_id=ip_id, ttl=ttl)


def _scenario(*, nat: bool, offset: float, lost_ids=(), delay=0.003):
    """Packets at A (inside) and B (outside the firewall).

    One conversation CLIENT:40000 -> SERVER:443 with 10 data segments; the
    firewall drops the segments whose IP ID is in ``lost_ids``, clamps the MSS
    from 1460 to 1360 and (with ``nat``) translates the client to NAT_IP:62000.
    A second conversation to BLOCKED:445 only ever shows SYNs at A."""
    a, b = [], []
    t = 100.0
    c_isn, s_isn = 1000, 50000
    out_src, out_port = (NAT_IP, 62000) if nat else (CLIENT, 40000)

    def forward(t, seq, ack, flags, ip_id, payload=b"", mss=None):
        a.append((t, _seg(CLIENT, SERVER, 40000, 443, seq, ack, flags, ip_id=ip_id, ttl=64, payload=payload, mss=mss)))
        if ip_id not in lost_ids:
            b.append((t + delay + offset, _seg(out_src, SERVER, out_port, 443, seq, ack, flags, ip_id=ip_id, ttl=63,
                                               payload=payload, mss=1360 if mss else None)))

    def back(t, seq, ack, flags, ip_id):
        b.append((t + offset, _seg(SERVER, out_src, 443, out_port, seq, ack, flags, ip_id=ip_id, ttl=60)))
        a.append((t + delay, _seg(SERVER, CLIENT, 443, 40000, seq, ack, flags, ip_id=ip_id, ttl=59)))

    forward(t, c_isn, 0, SYN, 1, mss=1460)
    back(t + 0.01, s_isn, c_isn + 1, SYN | ACK, 501)
    forward(t + 0.02, c_isn + 1, s_isn + 1, ACK, 2)
    seq = c_isn + 1
    for i in range(10):
        t2 = t + 0.1 + i * 0.05
        forward(t2, seq, s_isn + 1, PSH | ACK, 10 + i, payload=b"x" * 100)
        seq += 100
        back(t2 + 0.01, s_isn + 1, seq, ACK, 510 + i)
    for k in range(3):
        a.append((t + 0.2 + k, _seg(CLIENT, BLOCKED, 41000, 445, 7000, 0, SYN, ip_id=900 + k, ttl=64)))
    # Background so both captures cover a few seconds.
    a.append((t - 2, _seg(CLIENT, SERVER, 39999, 443, 1, 1, ACK, ip_id=3)))
    a.append((t + 5, _seg(CLIENT, SERVER, 39999, 443, 2, 1, ACK, ip_id=4)))
    b.append((t - 2 + offset + delay, _seg(out_src, SERVER, 39999 if not nat else 61999, 443, 1, 1, ACK, ip_id=3, ttl=63)))
    b.append((t + 5 + offset + delay, _seg(out_src, SERVER, 39999 if not nat else 61999, 443, 2, 1, ACK, ip_id=4, ttl=63)))
    return sorted(a, key=lambda p: p[0]), sorted(b, key=lambda p: p[0])


def _run(tmp_path, a, b):
    pa, pb = tmp_path / "a.pcap", tmp_path / "b.pcap"
    write_pcap(str(pa), a)
    write_pcap(str(pb), b)
    return compare_points(find_tshark(), str(pa), str(pb), "a.pcap", "b.pcap")


@needs_tshark
def test_losses_between_the_points_with_clock_offset(tmp_path):
    a, b = _scenario(nat=False, offset=5.0, lost_ids={13, 16})
    result = _run(tmp_path, a, b)
    assert result.offset_method == "both_directions"
    assert result.clock_offset_s == pytest.approx(5.0, abs=0.0005)
    assert result.delay_ms == pytest.approx(3.0, abs=0.5)
    flow = next(f for f in result.flows if f.label == "TCP 10.1.1.5:40000 -> 10.2.0.8:443")
    assert flow.a_to_b.lost == 2
    assert flow.b_to_a.lost == 0
    assert flow.hops == 1
    assert "mss" in flow.changes
    assert "nat" not in flow.changes
    assert result.lost_a_to_b == 2
    blocked = [row for row in result.only_a if "10.2.0.9:445" in row.label]
    assert blocked and blocked[0].syn_only and blocked[0].packets == 3
    assert result.only_b == []


@needs_tshark
def test_nat_between_the_points_is_followed_by_sequence_numbers(tmp_path):
    a, b = _scenario(nat=True, offset=-3.0, lost_ids={12})
    result = _run(tmp_path, a, b)
    assert result.clock_offset_s == pytest.approx(-3.0, abs=0.0005)
    flow = next(f for f in result.flows if "10.1.1.5:40000" in f.label)
    assert "nat" in flow.changes
    assert flow.translated == "TCP 198.51.100.1:62000 -> 10.2.0.8:443"
    assert flow.a_to_b.lost == 1


@needs_tshark
def test_nothing_in_common(tmp_path):
    a, _ = _scenario(nat=False, offset=0.0)
    other = [(1.0, _seg("192.0.2.1", "192.0.2.2", 1, 2, 5, 0, SYN, ip_id=77, ttl=64))]
    result = _run(tmp_path, a, other)
    assert result.matched_packets == 0
    assert result.offset_method == "none"
    assert result.flows == []


@needs_tshark
def test_endpoint(tmp_path, client):
    a, b = _scenario(nat=False, offset=1.0, lost_ids={15})
    pa, pb = tmp_path / "a.pcap", tmp_path / "b.pcap"
    write_pcap(str(pa), a)
    write_pcap(str(pb), b)
    with open(pa, "rb") as fa, open(pb, "rb") as fb:
        response = client.post("/compare-points", files={"point_a": ("lan.pcap", fa), "point_b": ("wan.pcap", fb)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["point_a"]["name"] == "lan.pcap"
    assert body["lost_a_to_b"] == 1
    bad = client.post("/compare-points", files={"point_a": ("a.pcap", b"not a capture"), "point_b": ("b.pcap", b"x")})
    assert bad.status_code == 400
    unauthenticated = client.post(
        "/compare-points", files={"point_a": ("a", b"x"), "point_b": ("b", b"y")},
        headers={"Authorization": "Bearer wrong"},
    )
    assert unauthenticated.status_code == 401
