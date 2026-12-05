"""DNS transaction tracking, including ID reuse on one conversation."""
from app.analysis.engine import CaptureState, _consume_packet


def _dns_packet(ts, src, dst, response=False):
    return {
        "frame_time_epoch": [str(ts)],
        "frame_len": ["60"],
        "frame_protocols": ["eth:ip:udp:dns"],
        "ip_src": [src], "ip_dst": [dst],
        "udp_stream": ["0"], "udp_srcport": ["53000"], "udp_dstport": ["53"],
        "dns_id": ["42"], "dns_qry_name": ["example.test"],
        "dns_flags_response": ["True" if response else "False"],
        "dns_flags_rcode": ["0"],
    }


def test_keeps_overlapping_dns_queries_with_the_same_id():
    state = CaptureState()
    _consume_packet(state, _dns_packet(1.0, "10.0.0.1", "10.0.0.53"))
    _consume_packet(state, _dns_packet(1.1, "10.0.0.1", "10.0.0.53"))
    _consume_packet(state, _dns_packet(1.2, "10.0.0.53", "10.0.0.1", response=True))
    _consume_packet(state, _dns_packet(1.4, "10.0.0.53", "10.0.0.1", response=True))

    assert [round(item.latency_s, 1) for item in state.dns_answered] == [0.2, 0.3]
    assert not state.dns_pending


# --- mDNS / LLMNR: multicast name discovery, not query/response DNS

def _mdns_packet(ts, src, dst, response=False, port="5353", name="_spotify-connect._tcp.local"):
    packet = _dns_packet(ts, src, dst, response)
    packet["udp_srcport"] = [port]
    packet["udp_dstport"] = [port]
    packet["dns_id"] = ["0"]
    packet["dns_qry_name"] = [name]
    return packet


def test_unanswered_mdns_query_is_not_pending_dns():
    state = CaptureState()
    _consume_packet(state, _mdns_packet(1.0, "192.168.1.10", "224.0.0.251"))
    assert not state.dns_pending
    assert state.dns_queries_seen == 0


def test_late_mdns_answer_is_not_a_slow_dns_exchange():
    state = CaptureState()
    _consume_packet(state, _mdns_packet(1.0, "192.168.1.10", "224.0.0.251"))
    _consume_packet(state, _mdns_packet(4.2, "192.168.1.20", "224.0.0.251", response=True))
    assert not state.dns_answered
    assert not state.dns_errors


def test_unanswered_llmnr_query_is_not_pending_dns():
    state = CaptureState()
    _consume_packet(state, _mdns_packet(1.0, "192.168.1.10", "224.0.0.252",
                                        port="5355", name="printer"))
    assert not state.dns_pending


def test_mdns_answer_still_names_the_host():
    state = CaptureState()
    packet = _mdns_packet(1.0, "192.168.1.20", "224.0.0.251", response=True,
                          name="macbook.local")
    packet["dns_a"] = ["192.168.1.20"]
    _consume_packet(state, packet)
    assert state.resolved.get("192.168.1.20") == "macbook.local"
