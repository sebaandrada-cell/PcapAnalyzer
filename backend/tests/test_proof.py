"""Repeatable proof of the issues (app/analysis/proof.py): filter, frames, command, hash."""
from __future__ import annotations

import ast
import gzip
import hashlib
import shlex
import struct
import subprocess
from pathlib import Path

import pytest

from app import cli, config, report
from app.analysis import proof
from app.analysis.engine import analyze_pcap
from app.models import Issue, IssueProof
from app.tshark import find_tshark
from tests import pcap_builder as b
from tests.test_report_lang import texts  # noqa: F401  (fixture)
from tests.test_services import _eth, _http, build_services_packets

BACKEND = Path(__file__).resolve().parents[1]
TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")
AUTH = {"Authorization": "Bearer test-token"}
C, S = "10.0.0.1", "10.0.0.9"


def _issue(issue_type: str, /, **evidence) -> Issue:
    return Issue(id="x", type=issue_type, severity="warning", title="t", detail="d", evidence=evidence)


def _filter(issue_type: str, /, **evidence):
    return proof.proof_filter(_issue(issue_type, **evidence))[0]


def _detector_types():
    """Every literal ``type=`` of an Issue(...) in app/detectors."""
    found = set()
    for path in (BACKEND / "app" / "detectors").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Issue":
                for keyword in node.keywords:
                    if keyword.arg == "type":
                        value = keyword.value
                        parts = [value.body, value.orelse] if isinstance(value, ast.IfExp) else [value]
                        found |= {p.value for p in parts if isinstance(p, ast.Constant)}
    return found


def test_every_issue_type_has_a_filter():
    by_conversation = {"ipv6_fallback", "asymmetric_route"}  # the whole conversations are the proof
    missing = _detector_types() - set(proof._BY_TYPE) - set(proof._STREAM_DETAIL) - by_conversation
    assert not missing


# --- untrusted values --------------------------------------------------------

@pytest.mark.parametrize("name", [
    "a' ; touch /tmp/x ; '", 'a" || frame', "$(id)", "`id`", "a,b", "a\nb", "-Yframe", "ñ.example", "", 5, None])
def test_hostile_names_never_reach_a_filter(name):
    assert _filter("dns_unanswered", server="10.0.0.53", query_name=name) is None
    assert _filter("wpad_not_found", names=[name]) is None
    assert _filter("saas_ssl_inspection", server_names=["ok.example", name]) is None


def test_only_well_formed_addresses_and_numbers():
    assert _filter("dns_servfail", server="10.0.0.53") == "dns.flags.rcode == 2 && ip.src == 10.0.0.53"
    assert _filter("dns_servfail", server="2001:DB8::1").endswith("ipv6.src == 2001:db8::1")
    for bad in ("10.0.0.53 || frame", "10.0.0", "fe80::1%eth0", None, 7):
        assert _filter("dns_servfail", server=bad) is None
    assert _filter("arp_spoofing", mac="02:00:00:00:00:01'") is None
    assert _filter("tcp_retransmissions", stream_id="1 || frame") is None
    assert _filter("rtp_quality", src=C, dst=S, ssrc="0x1 || frame") == \
        "rtp && ip.src == 10.0.0.1 && ip.dst == 10.0.0.9"
    assert _filter("port_scan", scanner=C, kind="hosts", port="80") is None
    assert _filter("some_future_type", server=S) is None


def test_command_can_be_pasted_as_it_is():
    display = 'dns.qry.name == "a.example" && tcp.port == 53'
    command = proof.proof_command(display, "oficina 1.pcap", ["tcp.port==8080,http"])
    assert "capture.pcapng" in command  # a name with spaces is not copied
    assert shlex.split(command) == ["tshark", "-n", "-r", "capture.pcapng",
                                    "-d", "tcp.port==8080,http", "-Y", display]
    for hostile in ("x;id.pcap", "$(id).pcap", "-w.pcap", "../x.pcap", "a'b.pcap", ""):
        assert shlex.split(proof.proof_command(display, hostile))[3] == "capture.pcapng"
    assert shlex.split(proof.proof_command(display, "oficina-1.pcap"))[3] == "oficina-1.pcap"


def test_partial_when_the_evidence_is_a_sample():
    ids = list(range(10))
    assert proof.proof_filter(_issue("tcp_syn_rst", stream_ids=ids, attempts=40))[1] is True
    assert proof.proof_filter(_issue("tcp_syn_rst", stream_ids=ids, attempts=10))[1] is False
    macs = ["02:00:00:00:00:%02x" % i for i in range(10)]
    assert proof.proof_filter(_issue("dhcp_no_response", clients=macs))[1] is True
    assert proof.proof_filter(_issue("dhcp_no_response", clients=macs[:2]))[1] is False
    # A long client list the filter does not use says nothing about the filter.
    assert proof.proof_filter(_issue("dns_servfail", server=S, clients=macs))[1] is False


# --- against tshark ----------------------------------------------------------

def _mixed_packets():
    pkts, t = [], 0.0

    def add(*packets):
        nonlocal t
        for packet in packets:
            t += 0.01
            pkts.append((t, packet))

    def said(sport, dport, payload, src=C, dst=S):
        add(_eth(b.tcp(src, dst, sport, dport, 1, 1, b.PSH | b.ACK, payload=payload)))

    said(41001, 21, b"pass secreto\r\n")  # some clients send it in lower case
    said(41002, 110, b"PASS secreto\r\n")
    said(41003, 143, b'a1 LOGIN "ana" "secreto"\r\n')
    said(41003, 143, b"a2 NOOP\r\n")
    said(41004, 25, b"AUTH LOGIN\r\n")
    said(41005, 23, b"ls\r\n")
    for i, (status, port) in enumerate([(b"404 Not Found", 80), (b"407 Proxy Authentication Required", 3128)]):
        pkts.extend(_http(42000 + i, "10.0.0.80", port, b"GET /wpad.dat HTTP/1.1\r\nHost: wpad\r\n"
                          b"Authorization: Basic YTpi\r\n\r\n",
                          b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n", 1.0 + i))
    t = 5.0
    for port in (1, 2, 3):
        add(_eth(b.tcp(C, S, 43000, port, 1, 0, b.SYN)))
        add(_eth(b.tcp(S, C, port, 43000, 0, 2, b.RST | b.ACK)))
    community = b"\x30\x0b\x02\x01\x01\x04\x06public"
    add(_eth(b.udp(C, S, 44000, 161, community)))
    add(_eth(b.udp(C, "10.0.0.53", 44001, 53, b.dns_query(1, "wpad.example"))))
    add(b.arp_announce(b.MAC_A, C), b.arp_announce(b.MAC_A, S))
    add(_eth(b.udp(C, S, 51820, 51820, struct.pack("<I", 1) + b"\x00" * 144)))  # WireGuard initiation
    return sorted(pkts, key=lambda p: p[0])


@needs_tshark
def test_filters_of_the_types_the_other_captures_do_not_produce(tmp_path):
    path = tmp_path / "mixed.pcap"
    b.write_pcap(str(path), _mixed_packets())
    cases = [
        (_issue("cleartext_credentials", protocol="FTP", server=S), 1),
        (_issue("cleartext_credentials", protocol="POP3", server=S), 1),
        (_issue("cleartext_credentials", protocol="IMAP", server=S), 1),
        (_issue("cleartext_credentials", protocol="SMTP", server=S), 1),
        (_issue("cleartext_credentials", protocol="HTTP Basic", server="10.0.0.80"), 2),
        (_issue("insecure_protocol", protocol="Telnet", servers=[S]), 1),
        (_issue("http_client_errors", server="10.0.0.80"), 2),
        (_issue("http_proxy_auth", proxies=["10.0.0.80"]), 1),
        (_issue("port_scan", scanner=C, kind="ports", target=S), 3),
        (_issue("port_scan", scanner=C, kind="hosts", port=2), 1),
        (_issue("wpad_not_found", names=["wpad.example"]), 1),
        (_issue("arp_spoofing", mac=":".join("%02x" % x for x in b.MAC_A)), 2),
        (_issue("tunnel_handshake_no_response", tunnel_type="wireguard", initiator=C, responder=S), 1),
    ]
    filters = [proof.proof_filter(issue)[0] for issue, _ in cases]
    assert None not in filters
    counts = proof.count_frames(TSHARK, str(path), filters, 60)
    assert {f: counts[f][0] for f in filters} == {f: n for f, (_, n) in zip(filters, cases)}


@needs_tshark
def test_every_filter_is_valid_for_this_tshark(sample_pcap):
    """One rejected filter would cost a retry on every capture that has it."""
    reasons = ("bad_password", "clock_skew", "ldap_signing_required", "locked")
    evidence = dict(
        server=S, servers=[S], client=C, clients=[C], reporter=S, icmp_type=3, code=4, router=S,
        affected_host=C, query_name="a.example", names=["a.example"], server_names=["a.example"],
        proxies=[S], ports=[3478], ip=S, mac="02:00:00:00:00:01", src=C, dst=S, source=C,
        destination=S, gateway_a=C, gateway_b=S, tunnel_type="esp", peer_a=C, peer_b=S, path_mtu=1400,
        initiator=C, responder=S, sender=C, silent_peer=S, scanner=C, kind="ports", target=S,
        server_port=1812, nas=S, registrar=S, ssrc="0x1234", by_server_and_code=[{"server": S, "code": 486}],
        reasons=dict.fromkeys(reasons, 1), protocols=["Kerberos", "SMB2", "LDAP"], alert_code=48)
    wifi = dict(evidence, clients=["02:00:00:00:00:01"], supplicants=["02:00:00:00:00:01"],
                **dict.fromkeys(("transmitter", "bssid", "sender", "responder", "access_point", "client"),
                                "02:00:00:00:00:02"))
    filters = {}
    for kind in proof._BY_TYPE:
        built = [f for f in (_filter(kind, **evidence), _filter(kind, **wifi)) if f]
        if kind not in ("cleartext_credentials", "insecure_protocol"):
            assert built, kind
        filters.update((f, kind) for f in built)
    for detail in proof._STREAM_DETAIL.values():
        filters["tcp.stream == 0 && %s" % detail] = detail
    for name, table in (("cleartext_credentials", proof._CLEARTEXT), ("insecure_protocol", proof._INSECURE)):
        for protocol in table:
            filters[_filter(name, protocol=protocol, server=S, servers=[S])] = protocol
    for proto in ("vrrp", "hsrp"):
        filters[_filter("fhrp_active_change", protocol=proto)] = proto
    assert not [f for f in filters if "," in f or f is None]
    counts = proof.count_frames(TSHARK, str(sample_pcap), list(filters), 60)
    assert set(filters) - set(counts) == set()


@needs_tshark
@pytest.mark.parametrize("build, linktype", [
    (b.build_sample_packets, 1), (b.build_dhcp_packets, 1), (b.build_radius_packets, 1),
    (b.build_troubleshooting_packets, 1), (b.build_download_packets, 1), (b.build_voip_packets, 1),
    (build_services_packets, 1), (b.build_wifi_packets, 127), (b.build_wifi_more_packets, 127)])
def test_every_issue_of_a_real_analysis_can_be_checked(build, linktype, tmp_path):
    path = tmp_path / "capture.pcap"
    b.write_pcap(str(path), build(), linktype=linktype)
    result = analyze_pcap(TSHARK, str(path), "capture.pcap", path.stat().st_size)
    assert result.issues
    assert [i.type for i in result.issues if i.proof is None] == []
    for found in result.issues:  # the slices share out exactly those frames
        assert len(found.proof.slots) <= config.PROOF_TIME_SLOTS
        assert sum(found.proof.slots) == found.proof.frames
    for issue in result.issues[:3]:  # the command gives the frames it promises
        args = shlex.split(issue.proof.command)
        args[0], args[args.index("-r") + 1] = TSHARK, str(path)
        out = subprocess.run(args + ["-T", "fields", "-e", "frame.number"], stdout=subprocess.PIPE, check=True)
        frames = [int(line) for line in out.stdout.split()]
        assert (len(frames), frames[0], frames[-1]) == (
            issue.proof.frames, issue.proof.first_frame, issue.proof.last_frame)
    for issue in result.issues:
        if issue.type == "tcp_retransmissions":
            assert issue.proof.frames == issue.evidence["retransmissions"]


@needs_tshark
def test_a_rejected_filter_does_not_lose_the_others(sample_pcap):
    counts = proof.count_frames(TSHARK, str(sample_pcap), ["tcp", "no.such.field == 1", "dns"], 60)
    assert set(counts) == {"tcp", "dns"} and counts["tcp"][0] > 0


@needs_tshark
def test_cut_capture_still_gets_its_proof(sample_pcap, tmp_path):
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(sample_pcap.read_bytes()[:-7])
    assert proof.count_frames(TSHARK, str(cut), ["tcp"], 60)["tcp"][0] > 0


@needs_tshark
def test_frames_are_placed_in_time(sample_pcap, monkeypatch):
    monkeypatch.setattr(config, "PROOF_TIME_SLOTS", 4)
    issue = _issue("dhcp_nak")
    monkeypatch.setattr(proof, "proof_filter", lambda _: ("frame.number == 1 or frame.number > 54", False))
    proof.attach_proofs([issue], TSHARK, str(sample_pcap), "x.pcap", 60, duration_s=14.1)
    assert issue.proof.slots == [1, 0, 0, 2] and issue.proof.slot_s == pytest.approx(3.525, abs=1e-4)
    proof.attach_proofs([issue], TSHARK, str(sample_pcap), "x.pcap", 60, duration_s=0)
    assert issue.proof.frames == 3 and issue.proof.slots == [] and issue.proof.slot_s is None


def test_time_limit_and_switch(monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired("tshark", 1)
    monkeypatch.setattr(proof.subprocess, "run", slow)
    issue = _issue("dhcp_nak")
    proof.attach_proofs([issue], "tshark", "x.pcap", "x.pcap", 5)
    assert issue.proof is None
    monkeypatch.setattr(config, "PROOF_MAX_ISSUES", 0)
    proof.attach_proofs([issue], "tshark", "x.pcap", "x.pcap", 5)
    assert issue.proof is None


# --- hash and outputs --------------------------------------------------------

@needs_tshark
def test_sha256_is_the_one_of_the_uploaded_file(client, sample_pcap):
    import zstandard
    raw = sample_pcap.read_bytes()
    for name, content in (("a.pcap", raw), ("a.pcap.gz", gzip.compress(raw)),
                          ("a.pcap.zst", zstandard.ZstdCompressor().compress(raw))):
        response = client.post("/analyze", headers=AUTH, files={"file": (name, content)})
        assert response.status_code == 200
        assert response.json()["file"]["sha256"] == hashlib.sha256(content).hexdigest()


@needs_tshark
def test_command_line_shows_hash_and_filters(sample_pcap, capsys):
    cli.main(["analyze", str(sample_pcap), "--markdown", "--lang", "es"])
    out = capsys.readouterr().out
    assert "**SHA-256:** %s" % hashlib.sha256(sample_pcap.read_bytes()).hexdigest() in out
    assert "  Filtro: `tcp.stream == " in out


@pytest.mark.parametrize("lang, expected", [
    ("es", ("Filtro de Wireshark: tcp.stream == 1 &amp;&amp; tcp.analysis.retransmission",
            "42 tramas, de la 10 a la 93", "Cómo comprobar estos avisos", "SHA-256 de la captura: " + "ab" * 32)),
    ("en", ("Wireshark filter:", "42 frames, from 10 to 93", "How to check these problems",
            "SHA-256 of the capture:"))])
def test_report_carries_the_proof(texts, lang, expected):  # noqa: F811
    from tests.test_llm import make_analysis
    analysis = make_analysis(issue_count=1)
    analysis.file.sha256 = "ab" * 32
    analysis.issues[0].proof = IssueProof(
        filter="tcp.stream == 1 && tcp.analysis.retransmission", frames=42, first_frame=10, last_frame=93)
    assert report.build_report(analysis, lang=lang)[:4] == b"%PDF"
    joined = "\n".join(texts)
    for text in expected:
        assert text in joined, text


def test_frames_text():
    one = IssueProof(filter="dns", frames=1, first_frame=7, last_frame=7, partial=True)
    assert proof.frames_text(one, "es") == "1 trama (la 7); solo los primeros casos"
    assert proof.frames_text(one, "en") == "1 frame (number 7); only the first cases"
