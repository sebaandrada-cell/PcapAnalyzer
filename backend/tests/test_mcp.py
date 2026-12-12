"""Local MCP server: the tools (app/mcp_tools.py) and the stdio server.

The tool tests need no MCP SDK and run on every Python the backend supports;
the stdio tests need ``requirements-mcp.txt`` (Python 3.10+) and are skipped
without it.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import zstandard

from app import config
from app.mcp_tools import LocalCaptures
from app.tshark import find_tshark

BACKEND = Path(__file__).resolve().parents[1]
TLS_PCAP = Path(__file__).parent / "fixtures" / "tls_https.pcapng"

TSHARK = find_tshark()
needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

try:  # the stdio server needs the SDK; the tools do not
    import mcp  # noqa: F401
    HAS_SDK = True
except ImportError:
    HAS_SDK = False
needs_sdk = pytest.mark.skipif(not HAS_SDK, reason="MCP SDK not installed (requirements-mcp.txt)")


def _call(captures: LocalCaptures, name: str, **arguments):
    text, is_error = captures.call(name, arguments)
    return json.loads(text), is_error


class TestDefinitions:
    def test_every_capture_tool_takes_a_capture_id(self):
        tools = {t["name"]: t for t in LocalCaptures("tshark").tool_definitions()}
        assert set(tools) == {
            "analyze_capture", "capture_overview", "filter_packets", "stream_detail",
            "statistics", "follow_stream", "protocol_reference", "tcp_stream_graph",
        }
        for name, tool in tools.items():
            required = tool["inputSchema"]["required"]
            if name == "analyze_capture":
                assert required == ["path"]
            elif name == "protocol_reference":
                assert "capture_id" not in tool["inputSchema"]["properties"]
            else:
                assert required[0] == "capture_id"
        # Defaults are filled in by the dispatcher, so they are not required here.
        assert tools["filter_packets"]["inputSchema"]["required"] == ["capture_id", "display_filter", "fields"]

    def test_descriptions_say_whether_content_is_visible(self):
        hidden = LocalCaptures("tshark").tool_definitions()
        shown = LocalCaptures("tshark", allow_content=True).tool_definitions()
        assert "--allow-content" in hidden[0]["description"] and "hidden" in hidden[0]["description"]
        assert "are visible" in shown[0]["description"]


class TestPaths:
    def test_rejects_missing_and_non_captures(self, tmp_path):
        captures = LocalCaptures("tshark")
        result, is_error = _call(captures, "analyze_capture", path=str(tmp_path / "nope.pcap"))
        assert is_error and "No capture file" in result["error"]
        text = tmp_path / "notes.txt"
        text.write_text("not a capture")
        result, is_error = _call(captures, "analyze_capture", path=str(text))
        assert is_error and "not a .pcap" in result["error"]

    def test_roots_limit_what_can_be_read(self, tmp_path, sample_pcap):
        allowed = tmp_path / "captures"
        allowed.mkdir()
        captures = LocalCaptures("tshark", roots=[str(allowed)])
        result, is_error = _call(captures, "analyze_capture", path=str(sample_pcap))
        assert is_error and "outside the folders" in result["error"]
        # A symlink inside the root that points outside it does not get through.
        link = allowed / "link.pcap"
        os.symlink(str(sample_pcap), str(link))
        result, is_error = _call(captures, "analyze_capture", path=str(link))
        assert is_error and "outside the folders" in result["error"]

    def test_size_limit(self, tmp_path, sample_pcap, monkeypatch):
        monkeypatch.setattr(config, "MAX_UPLOAD_MB", 0)
        result, is_error = _call(LocalCaptures("tshark"), "analyze_capture", path=str(sample_pcap))
        assert is_error and "MAX_UPLOAD_MB" in result["error"]

    def test_unknown_capture_and_tool(self):
        captures = LocalCaptures("tshark")
        result, is_error = _call(captures, "capture_overview", capture_id="nope")
        assert is_error and "analyze_capture" in result["error"]
        result, is_error = _call(captures, "delete_everything")
        assert is_error and "Unknown tool" in result["error"]

    def test_bad_decode_as(self, sample_pcap):
        result, is_error = _call(LocalCaptures("tshark"), "analyze_capture",
                                 path=str(sample_pcap), decode_as=["tcp.port==99999,http"])
        assert is_error


def test_protocol_reference_needs_no_capture():
    result, is_error = _call(LocalCaptures("tshark"), "protocol_reference", topic="dns")
    assert not is_error and result["topic"] == "dns" and result["text"]


@needs_tshark
class TestAnalysis:
    def test_analyze_then_drill_down(self, sample_pcap):
        captures = LocalCaptures(TSHARK)
        result, is_error = _call(captures, "analyze_capture", path=str(sample_pcap))
        assert not is_error
        assert result["file"]["name"] == sample_pcap.name
        assert result["issues"] and sum(result["issues_by_severity"].values()) >= len(result["issues"])
        assert set(result["issues"][0]) <= {"id", "type", "severity", "title", "detail", "conversation", "evidence"}
        assert result["content_visible"] is False

        overview, is_error = _call(captures, "capture_overview", capture_id=result["capture_id"])
        assert not is_error and overview["summary"]["packets"] == result["summary"]["packets"]
        rows, is_error = _call(captures, "filter_packets", capture_id=result["capture_id"],
                               display_filter="tcp", fields=["frame.number", "ip.src"])
        assert not is_error and rows["rows"]

    def test_content_needs_the_launch_flag(self):
        hidden = LocalCaptures(TSHARK)
        cid = _call(hidden, "analyze_capture", path=str(TLS_PCAP))[0]["capture_id"]
        result, is_error = _call(hidden, "follow_stream", capture_id=cid, stream_id=0)
        assert is_error and result["error"] == "content_disabled"
        assert "--allow-content" in result["hint"]
        result, is_error = _call(hidden, "filter_packets", capture_id=cid,
                                 display_filter="tcp", fields=["tcp.payload"])
        assert is_error

        shown = LocalCaptures(TSHARK, allow_content=True)
        cid = _call(shown, "analyze_capture", path=str(TLS_PCAP))[0]["capture_id"]
        result, is_error = _call(shown, "follow_stream", capture_id=cid, stream_id=0)
        assert not is_error

    def test_tcp_stream_graph_without_points(self):
        captures = LocalCaptures(TSHARK)
        cid = _call(captures, "analyze_capture", path=str(TLS_PCAP))[0]["capture_id"]
        graph, is_error = _call(captures, "tcp_stream_graph", capture_id=cid, stream_id=0)
        assert not is_error
        assert "points" not in graph and graph["a_to_b"]["verdict"] in {"few_data", "loss", "receiver_window", "sender"}
        result, is_error = _call(captures, "tcp_stream_graph", capture_id=cid, stream_id=999)
        assert is_error

    def test_zstd_is_expanded_and_cleaned_up(self, tmp_path, monkeypatch):
        packed = tmp_path / "tls.pcapng.zst"
        packed.write_bytes(zstandard.ZstdCompressor().compress(TLS_PCAP.read_bytes()))
        monkeypatch.setattr(config, "MCP_MAX_CAPTURES", 1)
        captures = LocalCaptures(TSHARK)
        first, is_error = _call(captures, "analyze_capture", path=str(packed))
        assert not is_error and first["summary"]["packets"] > 0
        expanded = captures._captures[first["capture_id"]].temp_path
        assert expanded and os.path.exists(expanded)
        # A second capture evicts the first (limit 1) and deletes its expanded copy.
        second, _ = _call(captures, "analyze_capture", path=str(TLS_PCAP))
        assert not os.path.exists(expanded)
        result, is_error = _call(captures, "capture_overview", capture_id=first["capture_id"])
        assert is_error
        captures.close()
        assert not captures._captures


def _jsonrpc(proc, message):
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()
    if "id" in message:
        return json.loads(proc.stdout.readline())
    return None


@needs_sdk
@needs_tshark
def test_stdio_server_handshake_era(sample_pcap):
    """A client that still opens with ``initialize`` (most clients today)."""
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.mcp_server", "--lang", "en"], cwd=str(BACKEND),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        init = _jsonrpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0"}}})
        assert init["result"]["serverInfo"]["name"] == "pcapanalyzer"
        _jsonrpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = _jsonrpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        assert {t["name"] for t in tools} >= {"analyze_capture", "tcp_stream_graph"}
        assert all(t["annotations"]["readOnlyHint"] for t in tools)
        call = _jsonrpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "analyze_capture", "arguments": {"path": str(sample_pcap)}}})["result"]
        assert not call.get("isError")
        assert json.loads(call["content"][0]["text"])["issues"]
    finally:
        proc.stdin.close()
        proc.wait(timeout=20)
    assert proc.returncode == 0


@needs_sdk
@needs_tshark
def test_stdio_server_with_the_sdk_client(sample_pcap):
    """The SDK's own client, which negotiates the newest protocol it knows."""
    import anyio
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters

    async def run():
        params = StdioServerParameters(command=sys.executable, args=["-m", "app.mcp_server"], cwd=str(BACKEND))
        async with Client(params) as client:
            tools = await client.list_tools()
            assert "analyze_capture" in {t.name for t in tools.tools}
            result = await client.call_tool("analyze_capture", {"path": str(sample_pcap)})
            assert not result.is_error
            data = json.loads(result.content[0].text)
            overview = await client.call_tool("capture_overview", {"capture_id": data["capture_id"]})
            assert not overview.is_error

    anyio.run(run)
