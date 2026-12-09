""""Decode As" rules: services on unusual ports reach the detectors."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from app import config
from app.analysis.engine import analyze_pcap, query_packets
from app.decode_as import (
    DECODE_AS_PROTOCOLS,
    DecodeAsError,
    decode_as_args,
    normalize_rule,
    parse_rules,
)
from app.models import AnalysisResult
from app.tshark import find_tshark
from tests.pcap_builder import MAC_A, MAC_B, radius, udp, write_pcap

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

NAS, SERVER = "10.2.0.10", "10.2.0.20"
PORT = 11812  # no dissector claims it, so RADIUS here is plain UDP data
RULE = "udp.port==%d,radius" % PORT


def _radius_rejects():
    pkts = []
    for i in range(4):
        user = b"user%d" % i
        req = radius(1, i + 1, [(1, user), (2, b"\x00" * 16)], authenticator=bytes([i + 1]) * 16)
        pkts.append((1.0 + i, MAC_A + MAC_B + b"\x08\x00" + udp(NAS, SERVER, 50000, PORT, req)))
        rej = radius(3, i + 1, [(18, b"Authentication failed")])
        pkts.append((1.05 + i, MAC_B + MAC_A + b"\x08\x00" + udp(SERVER, NAS, PORT, 50000, rej)))
    return pkts


@pytest.fixture
def odd_port_pcap(tmp_path):
    path = tmp_path / "odd.pcap"
    write_pcap(str(path), _radius_rejects())
    return path


class TestRules:
    def test_canonical_form(self):
        assert normalize_rule(" TCP.Port == 8081 , HTTP ") == "tcp.port==8081,http"
        assert normalize_rule("udp.port==1645,radius") == "udp.port==1645,radius"

    @pytest.mark.parametrize("raw", [
        "tcp.port==8081",                     # no protocol
        "tcp.port==0,http",                   # port out of range
        "tcp.port==70000,http",
        "tcp.port==8081-8090,http",           # ranges are not accepted
        "ip.addr==10.0.0.1,http",             # only tcp/udp ports
        "tcp.port==8081,radius",              # RADIUS runs over UDP
        "udp.port==53,http",
        "tcp.port==8081,http -o x:y",         # extra tshark options
        "tcp.port==8081,http;rm",
        "tcp.port==8081,isakmp",              # renamed in Wireshark 5.0
    ])
    def test_rejects(self, raw):
        with pytest.raises(DecodeAsError):
            normalize_rule(raw)

    def test_duplicates_conflicts_and_limit(self, monkeypatch):
        assert parse_rules(["tcp.port==8081,http", "TCP.PORT==8081,HTTP", ""]) == ["tcp.port==8081,http"]
        with pytest.raises(DecodeAsError):
            parse_rules(["tcp.port==8081,http", "tcp.port==8081,tls"])
        # The same port over TCP and UDP is two rules.
        assert len(parse_rules(["tcp.port==5060,sip", "udp.port==5060,sip"])) == 2
        monkeypatch.setattr(config, "MAX_DECODE_AS_RULES", 2)
        with pytest.raises(DecodeAsError):
            parse_rules(["tcp.port==1,http", "tcp.port==2,http", "tcp.port==3,http"])

    def test_args_are_rebuilt_from_parts(self):
        assert decode_as_args(["tcp.port==8081,http"]) == ["-d", "tcp.port==8081,http"]
        assert decode_as_args(None) == []

    def test_result_model_validates_rules(self):
        fields = AnalysisResult.model_fields
        assert "decode_as" in fields
        with pytest.raises(ValueError):
            AnalysisResult.model_validate({"decode_as": ["tcp.port==1,http -o a:b"]})

    def test_frontend_offers_the_same_protocols(self):
        source = (Path(__file__).resolve().parents[2] / "frontend" / "src" / "decodeAs.ts").read_text()
        for layer, protocols in DECODE_AS_PROTOCOLS.items():
            block = re.search(r"%s: \[([^\]]*)\]" % layer, source)
            assert block, layer
            assert re.findall(r"'([a-z0-9]+)'", block.group(1)) == list(protocols)


@needs_tshark
def test_every_offered_protocol_is_accepted_by_tshark(odd_port_pcap):
    """tshark refuses unknown targets; CI runs this with 4.2 and 4.6."""
    rules = []
    for layer, protocols in DECODE_AS_PROTOCOLS.items():
        rules += ["%s.port==%d,%s" % (layer, 20000 + i, proto) for i, proto in enumerate(protocols)]
    args = []
    for rule in rules:
        args += ["-d", rule]
    proc = subprocess.run(
        [find_tshark(), "-r", str(odd_port_pcap), "-n", *args, "-c", "1"],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr


def _types(result):
    return {issue.type for issue in result.issues}


@needs_tshark
class TestAnalysis:
    def test_without_rule_the_service_is_invisible(self, odd_port_pcap):
        result = analyze_pcap(find_tshark(), str(odd_port_pcap), "odd.pcap", 1)
        assert result.decode_as == []
        assert "radius_access_reject" not in _types(result)

    def test_rule_makes_the_service_reach_the_detectors(self, odd_port_pcap):
        result = analyze_pcap(find_tshark(), str(odd_port_pcap), "odd.pcap", 1, decode_as=[RULE])
        assert result.decode_as == [RULE]
        assert "radius_access_reject" in _types(result)

    def test_packet_queries_use_the_same_rules(self, odd_port_pcap):
        tshark = find_tshark()
        result = analyze_pcap(tshark, str(odd_port_pcap), "odd.pcap", 1, decode_as=[RULE])
        rows, _, matched = query_packets(tshark, str(odd_port_pcap), result, "radius", 50, 0)
        assert matched == 8 and all(r.protocol == "RADIUS" for r in rows)


@needs_tshark
class TestApi:
    def _post(self, client, pcap, rules, path="/analyze"):
        with open(pcap, "rb") as fh:
            return client.post(
                path,
                files={"file": ("odd.pcap", fh, "application/octet-stream")},
                data={"decode_as": rules},
            )

    def test_analyze_with_rules(self, client, odd_port_pcap):
        response = self._post(client, odd_port_pcap, [RULE])
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["decode_as"] == [RULE]
        assert "radius_access_reject" in {issue["type"] for issue in body["issues"]}

    def test_invalid_rule_is_rejected_before_reading_the_file(self, client, odd_port_pcap):
        response = self._post(client, odd_port_pcap, ["tcp.port==8081,http -o x:y"])
        assert response.status_code == 400
        assert "Decode As" in response.json()["detail"]

    def test_async_with_rules(self, client, odd_port_pcap):
        import time

        response = self._post(client, odd_port_pcap, [RULE], "/analyze/async")
        assert response.status_code == 202, response.text
        job = None
        for _ in range(100):
            job = client.get("/jobs/%s" % response.json()["job_id"]).json()
            if job["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert job["status"] == "done", job
        assert job["result"]["decode_as"] == [RULE]


@needs_tshark
def test_agent_tools_see_the_decoded_service(odd_port_pcap, tmp_path):
    from app.agent.tools import ToolContext, filter_packets
    from app.sessions import SessionStore

    tshark = find_tshark()
    analysis = analyze_pcap(tshark, str(odd_port_pcap), "odd.pcap", 1,
                            decode_as=[RULE])
    store = SessionStore(directory=str(tmp_path / "s"))
    session = store.create("tok", str(odd_port_pcap), "odd.pcap", analysis)
    with store.decrypted_pcap(session) as path:
        ctx = ToolContext(session=session, pcap_path=path, tshark_path=tshark)
        result = filter_packets(ctx, "radius.code == 3", ["frame.number"])
    assert not result.is_error, result.content
    assert len(result.content["rows"]) == 4
