"""Tools of the local MCP server (app/mcp_server.py), without the MCP SDK.

The server runs on the technician's own machine and reads captures from its
disk in place: nothing is uploaded and nothing leaves the machine except what
these tools return to the technician's AI assistant. That output follows the
same privacy rules as the in-app investigation (app/agent/tools.py): without
the content permission, packet contents, URL queries, packet comments, Wi-Fi
network names and credentials stay hidden. The permission is a launch flag the person sets in
their MCP client's configuration (``--allow-content``); the model cannot grant
it to itself.

This module has no dependency on the ``mcp`` package (Python 3.10+) so it is
tested on the Python 3.9 the backend still supports.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import config
from .agent.tools import (
    TOOL_DEFINITIONS, ToolContext, ToolResult, _DEFAULTS, execute_tool, serialize_result,
)
from .analysis import analyze_pcap
from .analysis.stream_graph import build_stream_graph
from .capture_files import CaptureFileError, ZSTD_MAGIC, decompress_zstd, looks_like_capture
from .decode_as import DecodeAsError, parse_rules as parse_decode_as
from .i18n import use_lang
from .sessions import Session
from .tshark import TsharkError, TsharkTimeoutError

logger = logging.getLogger("pcapanalyzer.mcp")

_ISSUE_KEYS = {"id", "type", "severity", "title", "detail", "conversation", "evidence"}


class McpToolError(Exception):
    """A tool call that cannot be served; the message goes back to the model."""


@dataclass
class _Capture:
    session: Session
    pcap_path: str  # the file tshark reads: the original, or the expanded .zst
    temp_path: Optional[str] = None  # expanded .zst, deleted with the capture


def _text(content: Any) -> str:
    return json.dumps(content, ensure_ascii=False, default=str)


class LocalCaptures:
    """Captures analysed in this server process, kept by id in memory.

    ``roots``, when given, are the only folders captures may be read from.
    """

    def __init__(
        self,
        tshark_path: str,
        allow_content: bool = False,
        roots: Sequence[str] = (),
        lang: str = "es",
    ) -> None:
        self.tshark_path = tshark_path
        self.allow_content = allow_content
        self.roots = [os.path.realpath(os.path.expanduser(r)) for r in roots]
        self.lang = "en" if lang == "en" else "es"
        self._captures: "OrderedDict[str, _Capture]" = OrderedDict()
        self._lock = threading.Lock()

    # ---- definitions ---------------------------------------------------------
    def tool_definitions(self) -> List[Dict[str, Any]]:
        """Name, description and JSON schema of every tool, MCP style."""
        content_note = (
            " Packet contents are visible: the person started the server with --allow-content."
            if self.allow_content else
            " Packet contents, URL queries, packet comments, credentials and Wi-Fi network names are "
            "hidden; only the person can lift that, by starting the server with --allow-content."
        )
        tools: List[Dict[str, Any]] = [{
            "name": "analyze_capture",
            "description": (
                "Analyse a .pcap/.pcapng capture (also .gz or .zst) that is on this machine, with "
                "PcapAnalyzer's detectors. Returns a capture_id for the other tools, the capture "
                "summary, its limits (capture_quality: read it before trusting the findings) and "
                "every detected issue with severity and evidence. The file is read in place and "
                "never uploaded." + content_note
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path of the capture file on this machine."},
                    "decode_as": {
                        "type": "array", "items": {"type": "string"},
                        "description": "Optional Wireshark 'Decode As' rules such as 'tcp.port==8443,http'.",
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        }]
        for definition in TOOL_DEFINITIONS:
            schema = copy.deepcopy(definition["input_schema"])
            schema["properties"] = dict(
                {"capture_id": {"type": "string", "description": "Id returned by analyze_capture."}},
                **schema["properties"],
            )
            defaults = _DEFAULTS.get(definition["name"], {})
            if definition["name"] == "protocol_reference":
                # Curated protocol notes: they do not depend on any capture.
                schema["properties"].pop("capture_id")
                schema["required"] = [k for k in schema["required"] if k not in defaults]
            else:
                schema["required"] = ["capture_id"] + [k for k in schema["required"] if k not in defaults]
            tools.append({
                "name": definition["name"],
                "description": definition["description"] + content_note,
                "inputSchema": schema,
            })
        tools.append({
            "name": "tcp_stream_graph",
            "description": (
                "What limits the transfer of one TCP conversation, per direction: loss (2% or more "
                "retransmitted), receiver_window (the receiver's window is full or zero), sender (the "
                "sender does not fill the window) or few_data. Includes bytes, throughput, bytes in "
                "flight and retransmissions. Same verdict as the TCP graph in the web app."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "capture_id": {"type": "string", "description": "Id returned by analyze_capture."},
                    "stream_id": {"type": "integer", "minimum": 0, "description": "tcp.stream number."},
                },
                "required": ["capture_id", "stream_id"],
                "additionalProperties": False,
            },
        })
        return tools

    # ---- dispatch --------------------------------------------------------------
    def call(self, name: str, arguments: Optional[Dict[str, Any]]) -> Tuple[str, bool]:
        """Run a tool; returns (JSON text, is_error). Never raises."""
        args = dict(arguments or {})
        try:
            with use_lang(self.lang):
                if name == "analyze_capture":
                    return _text(self.analyze(args.get("path"), args.get("decode_as"))), False
                if name == "tcp_stream_graph":
                    return _text(self.stream_graph(args.get("capture_id"), args.get("stream_id"))), False
                if name == "protocol_reference":
                    return self._agent_tool(None, name, args)
                if name in {d["name"] for d in TOOL_DEFINITIONS}:
                    capture = self._get(args.pop("capture_id", None))
                    return self._agent_tool(capture, name, args)
                raise McpToolError("Unknown tool: %s" % name)
        except McpToolError as exc:
            return _text({"error": str(exc)}), True
        except Exception:
            logger.exception("MCP tool %s failed", name)  # traceback only, never capture data
            return _text({"error": "The tool failed unexpectedly."}), True

    def _agent_tool(self, capture: Optional[_Capture], name: str, args: Dict[str, Any]) -> Tuple[str, bool]:
        if capture is None:
            # protocol_reference reads no capture; any session object will do.
            ctx = ToolContext(session=None, pcap_path="", tshark_path=self.tshark_path)  # type: ignore[arg-type]
        else:
            capture.session.last_used_at = time.time()
            ctx = ToolContext(session=capture.session, pcap_path=capture.pcap_path, tshark_path=self.tshark_path)
        result = execute_tool(ctx, name, args)
        if result.is_error and isinstance(result.content, dict) and result.content.get("error") == "content_disabled":
            result.content["hint"] = (
                "Packet contents are hidden. Only the person can allow them, by adding --allow-content to "
                "this server's launch arguments in their MCP client; they may contain credentials.")
        text, _ = serialize_result(result)
        return text, result.is_error

    # ---- analyze_capture -------------------------------------------------------
    def _check_path(self, path: Any) -> str:
        if not isinstance(path, str) or not path.strip():
            raise McpToolError("path must be the path of a capture file.")
        real = os.path.realpath(os.path.expanduser(path.strip()))
        if self.roots and not any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in self.roots):
            raise McpToolError(
                "That file is outside the folders this server may read: %s." % ", ".join(self.roots))
        if not os.path.isfile(real):
            raise McpToolError("No capture file at that path.")
        size = os.path.getsize(real)
        if size > config.MAX_UPLOAD_MB * 1024 * 1024:
            raise McpToolError("The capture exceeds the %d MB maximum (MAX_UPLOAD_MB)." % config.MAX_UPLOAD_MB)
        with open(real, "rb") as handle:
            head = handle.read(8)
        if not looks_like_capture(head):
            raise McpToolError("That file is not a .pcap, .pcapng, or a .gz/.zst of one.")
        return real

    def analyze(self, path: Any, decode_as: Any = None) -> Dict[str, Any]:
        real = self._check_path(path)
        if decode_as is not None and (
            not isinstance(decode_as, list) or not all(isinstance(r, str) for r in decode_as)
        ):
            raise McpToolError("decode_as must be a list of rules such as 'tcp.port==8443,http'.")
        try:
            rules = parse_decode_as(decode_as)
        except DecodeAsError as exc:
            raise McpToolError(str(exc))
        size = os.path.getsize(real)
        temp_path: Optional[str] = None
        with open(real, "rb") as handle:
            if handle.read(4) == ZSTD_MAGIC:
                try:
                    temp_path = decompress_zstd(real)
                except CaptureFileError as exc:
                    raise McpToolError(exc.en if self.lang == "en" else exc.es)
        repaired: List[str] = []  # the copy to keep when tshark crashes with the original
        try:
            analysis = analyze_pcap(
                self.tshark_path, temp_path or real, os.path.basename(real), size, decode_as=rules,
                on_repaired=repaired.append)
        except TsharkTimeoutError:
            self._discard(temp_path)
            raise McpToolError("The analysis took longer than the maximum time.")
        except TsharkError:
            self._discard(temp_path)
            raise McpToolError("tshark could not read the capture.")
        except BaseException:
            self._discard(temp_path)
            raise
        if repaired:
            self._discard(temp_path)
            temp_path = repaired[0]
        pcap_path = temp_path or real
        now = time.time()
        capture_id = secrets.token_hex(6)
        session = Session(
            id=capture_id, principal_id="local-mcp", filename=os.path.basename(real),
            pcap_bytes=size, created_at=now, last_used_at=now, analysis=analysis,
            content_allowed=self.allow_content,
        )
        self._store(capture_id, _Capture(session=session, pcap_path=pcap_path, temp_path=temp_path))
        severities: Dict[str, int] = {}
        for issue in analysis.issues:
            severities[issue.severity] = severities.get(issue.severity, 0) + 1
        return {
            "capture_id": capture_id,
            "file": analysis.file.model_dump(exclude={"sha256"}),
            "summary": analysis.summary.model_dump(),
            "capture_quality": analysis.capture_quality.model_dump(
                exclude={"notes": {"__all__": {"title", "detail"}}}),
            "decode_as": analysis.decode_as,
            "issues_by_severity": severities,
            "issues": [i.model_dump(include=_ISSUE_KEYS) for i in analysis.issues[:config.TOOL_MAX_ROWS]],
            "issues_truncated": len(analysis.issues) > config.TOOL_MAX_ROWS,
            "content_visible": self.allow_content,
            "next": "capture_overview gives conversations, DNS/TLS/HTTP tables and expert info; "
                    "filter_packets and stream_detail go down to packets.",
        }

    # ---- tcp_stream_graph --------------------------------------------------------
    def stream_graph(self, capture_id: Any, stream_id: Any) -> Dict[str, Any]:
        capture = self._get(capture_id)
        if not isinstance(stream_id, int) or isinstance(stream_id, bool) or stream_id < 0:
            raise McpToolError("stream_id must be a tcp.stream number (0 or more).")
        capture.session.last_used_at = time.time()
        try:
            graph = build_stream_graph(self.tshark_path, capture.pcap_path, capture.session.analysis, stream_id)
        except TsharkTimeoutError:
            raise McpToolError("The graph took too long to compute.")
        except (TsharkError, OSError):
            raise McpToolError("tshark could not read the capture.")
        if graph is None:
            raise McpToolError("That TCP conversation is not in the capture.")
        # The per-bucket points are for drawing; the model gets the totals.
        return graph.model_dump(exclude={"points"})

    # ---- storage -----------------------------------------------------------------
    def _get(self, capture_id: Any) -> _Capture:
        with self._lock:
            capture = self._captures.get(capture_id) if isinstance(capture_id, str) else None
            if capture is None:
                raise McpToolError("Unknown capture_id: analyse the capture first with analyze_capture.")
            self._captures.move_to_end(capture_id)
            return capture

    def _store(self, capture_id: str, capture: _Capture) -> None:
        evicted: List[_Capture] = []
        with self._lock:
            self._captures[capture_id] = capture
            while len(self._captures) > config.MCP_MAX_CAPTURES:
                evicted.append(self._captures.popitem(last=False)[1])
        for old in evicted:
            self._discard(old.temp_path)

    @staticmethod
    def _discard(temp_path: Optional[str]) -> None:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass

    def close(self) -> None:
        """Delete the expanded .zst copies; called when the server exits."""
        with self._lock:
            captures = list(self._captures.values())
            self._captures.clear()
        for capture in captures:
            self._discard(capture.temp_path)
