"""Which fields of the analysis models the AI may see (allowlist).

capture_overview (agent) and the diagnosis summary (app/llm/context.py) used
to send whole models, minus a list of excluded fields: a field added to a
model later reached the model API without anyone deciding it should. Now
only the fields listed in ``AI_VISIBLE`` leave the machine; a model or field
that is not listed is dropped. ``AI_HIDDEN`` records the fields left out on
purpose, and tests/test_ai_visible.py fails when a model field is in
neither, so every new field needs a decision.

This is about structure. What a visible field may contain without the
"allow packet content" switch (URL queries, packet comments) is still
redacted by the callers.
"""
from __future__ import annotations

from typing import Any, Dict, FrozenSet

from pydantic import BaseModel


def _f(*names: str) -> FrozenSet[str]:
    return frozenset(names)


AI_VISIBLE: Dict[str, FrozenSet[str]] = {
    "FileInfo": _f("name", "size_bytes"),
    "Summary": _f("packets", "bytes", "duration_seconds", "conversations", "start_time_epoch",
                  "end_time_epoch", "avg_packets_per_second", "avg_bytes_per_second"),
    "CaptureQuality": _f("verdict", "duplicate_frames", "duplicate_pct", "truncated_frames",
                         "tcp_conversations_checked", "one_way_conversations",
                         "midstream_conversations", "capture_drop_events", "skipped_packets", "notes"),
    "QualityNote": _f("code", "severity"),
    "ProtocolStat": _f("protocol", "packets", "bytes", "packet_pct", "bytes_pct"),
    "TcpConversation": _f("stream_id", "src", "src_port", "dst", "dst_port", "packets", "bytes",
                          "bytes_src_to_dst", "bytes_dst_to_src", "start_time_epoch", "end_time_epoch",
                          "duration_seconds", "retransmissions", "retransmission_pct",
                          "spurious_retransmissions", "zero_window_events", "mss_client", "mss_server",
                          "handshake_rtt_ms", "dup_acks", "out_of_order", "lost_segments", "window_full",
                          "resets_midstream", "rtt_avg_ms", "rtt_max_ms"),
    "UdpConversation": _f("stream_id", "src", "src_port", "dst", "dst_port", "packets", "bytes",
                          "bytes_src_to_dst", "bytes_dst_to_src", "start_time_epoch", "end_time_epoch",
                          "duration_seconds"),
    "Conversations": _f("tcp", "udp", "top_talkers"),
    "TopTalker": _f("address", "packets", "bytes_sent", "bytes_received", "bytes_total"),
    "Tunnel": _f("type", "peer_a", "peer_b", "packets", "packets_a_to_b", "packets_b_to_a", "bytes",
                 "bytes_a_to_b", "bytes_b_to_a", "duration_s", "max_idle_s", "handshakes"),
    "Issue": _f("id", "type", "severity", "title", "detail", "conversation", "evidence"),
    "ExpertEntry": _f("severity", "group", "summary", "count", "first_packet"),
    "DnsQueryRow": _f("name", "client", "server", "status", "latency_ms"),
    "TlsSession": _f("stream_id", "client", "server", "version", "cipher", "sni", "alert"),
    "HttpRequestRow": _f("time", "client", "server", "method", "host", "uri", "status", "response_ms"),
    "DhcpLeaseRow": _f("client_mac", "hostname", "ip", "server", "status", "latency_ms"),
    "NetworkLocation": _f("neighbors", "gateway", "dhcp_routers", "dhcp_dns_servers"),
    "NetworkNeighbor": _f("protocol", "name", "port", "port_description", "vlan", "mgmt_ip", "platform",
                          "source_mac", "packets", "first_seen"),
    "GatewayGuess": _f("mac", "ip", "packets", "share_pct", "matches_dhcp"),
    "ResponseSplit": _f("server", "protocols", "network_ms", "network_samples", "server_ms",
                        "server_p95_ms", "server_think_ms", "samples", "verdict"),
    "ResponseTimes": _f("services"),
    "ServiceTiming": _f("server", "port", "name", "encrypted", "responses", "median_ms", "p95_ms",
                        "max_ms", "network_ms"),
    "RuledOutCheck": _f("code", "status", "seen", "value"),
    # Times, sizes, frame numbers and who did it: TCP headers only.
    "ConversationDigest": _f("stream_id", "issue_ids", "client", "server", "first_frame", "last_frame",
                             "start_s", "duration_s", "handshake", "bytes_from_client",
                             "bytes_from_server", "resent_by_client", "resent_by_server",
                             "first_resent_frame", "answers", "slowest_answer_ms",
                             "slowest_answer_frame", "silence_s", "silence_frames", "silence_ended_by",
                             "closed", "closed_by", "close_frame", "close_after_data_s"),
    "ServiceResponseTime": _f("protocol", "samples", "min_ms", "avg_ms", "max_ms"),
    "ResolvedName": _f("address", "name"),
}

# Left out on purpose. The quality notes and the English copies of issue
# texts repeat what the numbers and the Spanish texts already say: tokens,
# no information.
AI_HIDDEN: Dict[str, FrozenSet[str]] = {
    "QualityNote": _f("title", "detail", "title_en", "detail_en"),
    # The proof is for people: the agent runs its own filters.
    "Issue": _f("title_en", "detail_en", "proof"),
    "FileInfo": _f("sha256"),
    # Hundreds of chart points; the services summarise them.
    "ResponseTimes": _f("points", "total_points"),
    "ResponsePoint": _f("service", "t", "wait_ms", "stream_id", "frame"),
    "IssueProof": _f("filter", "frames", "first_frame", "last_frame", "partial", "command",
                     "slots", "slot_s"),
}


def visible_dump(value: Any) -> Any:
    """Plain data with only the allowlisted fields of every model inside ``value``."""
    if isinstance(value, BaseModel):
        allowed = AI_VISIBLE.get(type(value).__name__, frozenset())
        return {name: visible_dump(getattr(value, name))
                for name in type(value).model_fields if name in allowed}
    if isinstance(value, (list, tuple)):
        return [visible_dump(v) for v in value]
    if isinstance(value, dict):
        return {k: visible_dump(v) for k, v in value.items()}
    return value


_KEPT_AT_ZERO = ("stream_id", "start_s")


def compact(rows: Any) -> Any:
    """Rows without their empty fields (0, None, []), which cost tokens and say
    nothing: the prompts tell the model that a missing counter is 0."""
    return [{k: v for k, v in row.items()
             if k in _KEPT_AT_ZERO or (v is not None and v != 0 and v != [])} for row in rows]
