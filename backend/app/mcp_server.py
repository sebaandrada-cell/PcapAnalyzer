"""Local MCP server: PcapAnalyzer's detectors for the technician's AI assistant.

Runs on the technician's machine over stdio, launched by their MCP client
(Claude Desktop, Claude Code, an IDE...). Captures are read from the local
disk; the tools and their privacy rules live in app/mcp_tools.py.

    python -m app.mcp_server [--allow-content] [--root FOLDER ...] [--lang es|en]

Needs Python 3.10+ and ``pip install -r requirements-mcp.txt``. Nothing may be
written to stdout except protocol messages: logs go to stderr.
"""
from __future__ import annotations

import argparse
import logging
import sys
from typing import Any, List, Optional

from . import __version__
from .mcp_tools import LocalCaptures
from .tshark import find_tshark, install_instructions

_MISSING_SDK = (
    "The MCP server needs Python 3.10 or newer and the MCP SDK:\n"
    "    pip install -r requirements-mcp.txt\n"
)


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m app.mcp_server",
        description="PcapAnalyzer as a local MCP server (stdio). Captures never leave this machine.",
    )
    parser.add_argument(
        "--allow-content", action="store_true",
        help="Let the assistant see packet contents, URL queries, packet comments and credentials. "
             "Off by default.",
    )
    parser.add_argument(
        "--root", action="append", default=[], metavar="FOLDER",
        help="Only read captures inside this folder (repeatable). Default: any file the user can read.",
    )
    parser.add_argument("--lang", choices=("es", "en"), default="es", help="Language of the findings.")
    return parser.parse_args(argv)


def build_server(captures: LocalCaptures) -> Any:
    import anyio
    import mcp_types as types
    from mcp.server.lowlevel.server import Server

    tools = [
        types.Tool(
            name=t["name"],
            description=t["description"],
            input_schema=t["inputSchema"],
            annotations=types.ToolAnnotations(read_only_hint=True, open_world_hint=False),
        )
        for t in captures.tool_definitions()
    ]

    async def list_tools(ctx: Any, params: Any) -> Any:
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: Any) -> Any:
        # tshark runs block; keep the event loop free for pings and cancels.
        text, is_error = await anyio.to_thread.run_sync(captures.call, params.name, params.arguments)
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)

    return Server(
        "pcapanalyzer",
        version=__version__,
        instructions=(
            "PcapAnalyzer analyses network captures stored on this machine. Start with analyze_capture "
            "on the file path, read capture_quality and the issues, then use capture_overview, "
            "stream_detail, filter_packets or tcp_stream_graph with the capture_id it returns."
        ),
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        import anyio
        from mcp.server.stdio import stdio_server
    except ImportError:
        sys.stderr.write(_MISSING_SDK)
        return 2
    tshark = find_tshark()
    if tshark is None:
        sys.stderr.write(install_instructions() + "\n")
        return 2
    captures = LocalCaptures(tshark, allow_content=args.allow_content, roots=args.root, lang=args.lang)
    server = build_server(captures)

    async def run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    try:
        anyio.run(run)
    except KeyboardInterrupt:
        pass
    finally:
        captures.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
