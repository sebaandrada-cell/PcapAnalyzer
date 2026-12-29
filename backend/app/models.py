"""Pydantic models describing the analysis result.

These models are the contract shared by the HTTP API, the future React
frontend and the future LLM analysis layer — keep them free of FastAPI /
transport concerns.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, PrivateAttr, field_validator

try:  # Literal lives in typing from 3.8 on
    from typing import Literal
except ImportError:  # pragma: no cover
    from typing_extensions import Literal

Severity = Literal["critical", "warning", "info"]


class FileInfo(BaseModel):
    name: str
    size_bytes: int
    # Of the file as the user has it (before decompressing it or adding TLS
    # keys). None when the analysis did not see that file.
    sha256: Optional[str] = None


class Summary(BaseModel):
    packets: int
    bytes: int
    duration_seconds: float
    conversations: int
    start_time_epoch: Optional[float] = None
    end_time_epoch: Optional[float] = None
    avg_packets_per_second: float = 0.0
    avg_bytes_per_second: float = 0.0


class ProtocolStat(BaseModel):
    protocol: str
    packets: int
    bytes: int
    packet_pct: float
    bytes_pct: float


class TimeSeriesPoint(BaseModel):
    """Per-second traffic bucket. ``t`` is seconds since capture start.

    Sparse: seconds without traffic are omitted; the frontend fills gaps.
    """

    t: int
    packets: int
    bytes: int
    retransmissions: int
    # Lowest and highest frame number of that second (0 in older results).
    first_frame: int = 0
    last_frame: int = 0


class TrafficBucket(BaseModel):
    t: float  # start of the bucket, seconds since capture start
    packets: int
    bytes: int
    retransmissions: int
    first_frame: int
    last_frame: int


class TrafficWindow(BaseModel):
    """A closer look at part of the traffic chart (analysis/traffic_zoom.py). Sparse."""

    start: float
    end: float
    width: float  # seconds per bucket
    buckets: List[TrafficBucket] = Field(default_factory=list)
    truncated: bool = False


class TcpConversation(BaseModel):
    stream_id: int
    src: str
    src_port: int
    dst: str
    dst_port: int
    packets: int
    bytes: int
    bytes_src_to_dst: int
    bytes_dst_to_src: int
    start_time_epoch: float
    end_time_epoch: float
    duration_seconds: float
    retransmissions: int
    retransmission_pct: float
    spurious_retransmissions: int = 0  # already-ACKed data resent: not loss
    zero_window_events: int
    mss_client: Optional[int] = None
    mss_server: Optional[int] = None
    handshake_rtt_ms: Optional[float] = None
    # Wireshark "SEQ/ACK analysis" counters
    dup_acks: int = 0
    out_of_order: int = 0
    lost_segments: int = 0
    window_full: int = 0
    resets_midstream: int = 0
    rtt_avg_ms: Optional[float] = None  # tcp.analysis.ack_rtt
    rtt_max_ms: Optional[float] = None


class UdpConversation(BaseModel):
    stream_id: int
    src: str
    src_port: int
    dst: str
    dst_port: int
    packets: int
    bytes: int
    bytes_src_to_dst: int
    bytes_dst_to_src: int
    start_time_epoch: float
    end_time_epoch: float
    duration_seconds: float


class TopTalker(BaseModel):
    address: str
    packets: int
    bytes_sent: int
    bytes_received: int
    bytes_total: int


class Conversations(BaseModel):
    tcp: List[TcpConversation]
    udp: List[UdpConversation]
    top_talkers: List[TopTalker]


class PacketRow(BaseModel):
    """One row of the Wireshark-style packet list."""

    number: int
    time: float  # seconds since capture start
    src: str
    dst: str
    protocol: str
    length: int
    info: str
    stream: Optional[int] = None  # tcp.stream id (None for non-TCP)
    # Extra per-packet fields (all optional: absent for protocols without them).
    sport: Optional[int] = None
    dport: Optional[int] = None
    ttl: Optional[int] = None
    tcp_flags: List[str] = Field(default_factory=list)  # SYN, ACK, RST, FIN, PSH
    seq: Optional[int] = None  # relative tcp.seq
    ack: Optional[int] = None  # relative tcp.ack
    win: Optional[int] = None  # calculated window size
    payload: Optional[int] = None  # tcp.len
    rtt_ms: Optional[float] = None  # tcp.analysis.ack_rtt
    # Wireshark TCP-analysis flags raised on this packet (see engine._ANALYSIS_FLAGS)
    analysis: List[str] = Field(default_factory=list)
    expert: Optional[str] = None  # highest expert severity: error|warning|note|chat
    expert_message: Optional[str] = None


class PacketList(BaseModel):
    rows: List[PacketRow] = Field(default_factory=list)
    total: int = 0
    truncated: bool = False


class ServiceResponseTime(BaseModel):
    """Aggregated request→response latency for one protocol (Wireshark SRT)."""

    protocol: str
    samples: int
    min_ms: float
    avg_ms: float
    max_ms: float


class TlsSession(BaseModel):
    """One TLS session summary (Wireshark TLS view)."""

    stream_id: int
    client: str
    server: str
    version: Optional[str] = None
    cipher: Optional[str] = None
    sni: Optional[str] = None
    alert: Optional[str] = None


class HttpRequestRow(BaseModel):
    """One HTTP request with its response status (Wireshark HTTP stats)."""

    time: float
    client: str
    server: str
    method: str
    host: str
    uri: str
    status: Optional[int] = None  # None while unanswered in the capture
    response_ms: Optional[float] = None  # http.time: request -> response


class DnsQueryRow(BaseModel):
    """One DNS query with its resolution outcome (Wireshark 'DNS' stats)."""

    name: str
    client: str
    server: str
    status: str  # ok | slow | unanswered | servfail | nxdomain
    latency_ms: Optional[float] = None


class DhcpLeaseRow(BaseModel):
    """One DHCP transaction (grouped by xid) with its outcome."""

    client_mac: str
    hostname: Optional[str] = None
    ip: Optional[str] = None
    server: Optional[str] = None
    # bound | nak | no_offer | offered | declined | released
    status: str
    latency_ms: Optional[float] = None


class NetworkNeighbor(BaseModel):
    """A switch (or other device) announcing itself by LLDP or CDP."""

    protocol: Literal["lldp", "cdp"]
    name: str = ""              # LLDP system name / CDP device id
    port: str = ""              # port the announcement left from
    port_description: str = ""  # LLDP only
    vlan: Optional[int] = None  # port VLAN (LLDP) / native VLAN (CDP)
    mgmt_ip: str = ""
    platform: str = ""          # CDP only, e.g. the switch model
    source_mac: str = ""
    packets: int = 0
    first_seen: float = 0.0     # seconds from the start of the capture


class GatewayGuess(BaseModel):
    """MAC carrying the traffic between private and public addresses."""

    mac: str
    ip: str = ""                # from ARP, when the capture shows it
    packets: int
    share_pct: float            # of all private<->public frames
    matches_dhcp: bool = False  # ip is the router handed out by DHCP


class NetworkLocation(BaseModel):
    neighbors: List[NetworkNeighbor] = Field(default_factory=list)
    gateway: Optional[GatewayGuess] = None
    dhcp_routers: List[str] = Field(default_factory=list)
    dhcp_dns_servers: List[str] = Field(default_factory=list)


class StreamGraphPoint(BaseModel):
    """One time bucket of a TCP stream graph (a = the side that sent first)."""

    t: float  # seconds since capture start (bucket start)
    ab_bps: float = 0.0
    ba_bps: float = 0.0
    ab_in_flight: Optional[int] = None  # max bytes in flight a -> b
    ba_in_flight: Optional[int] = None
    ab_window: Optional[int] = None  # smallest window b advertised (limits a -> b)
    ba_window: Optional[int] = None
    ab_retrans: int = 0
    ba_retrans: int = 0


class StreamGraphDirection(BaseModel):
    bytes: int
    data_packets: int
    avg_bps: float
    max_in_flight: int
    retransmissions: int
    loss_pct: float
    window_full_pct: float  # time buckets with data where in flight reached the window
    zero_window: int  # zero windows advertised by the receiver
    # few_data | loss | receiver_window | sender
    verdict: str


class StreamGraph(BaseModel):
    """Wireshark-style TCP stream graph of one conversation (analysis/stream_graph.py)."""

    stream: int
    a: str
    b: str
    start: float
    duration: float
    bucket_s: float
    a_to_b: StreamGraphDirection
    b_to_a: StreamGraphDirection
    points: List[StreamGraphPoint]
    # Handshake not in the capture: windows are the raw (unscaled) values.
    window_scaling_unknown: bool = False
    truncated: bool = False


class LoginExchangeRequest(BaseModel):
    """One-time code from the address the start script opened."""

    code: str = Field(min_length=64, max_length=64)


class LoginExchangeResponse(BaseModel):
    token: str


class UpdateStatus(BaseModel):
    """Whether a newer release exists (app/updates.py)."""

    enabled: bool  # False: UPDATE_CHECK=0, nobody was asked
    current: str
    newer: Optional[str] = None  # None: up to date, or it could not be checked
    url: Optional[str] = None


class AiVisibility(BaseModel):
    """What the AI agent may read, straight from the lists that enforce it
    (app/agent/fields.py and app/agent/masking.py)."""

    header_prefixes: List[str]  # fields readable without the content switch
    filter_prefixes: List[str]  # also usable in filters (values not returned)
    content_fields: List[str]  # need the content switch
    field_by_field_protocols: List[str] = []  # any field of theirs not in header_prefixes is content
    query_hidden_fields: List[str]  # URL fields: path kept, query hidden
    hidden_info_protocols: List[str]  # Info column hidden (login commands)
    info_protocols: List[str] = []  # Info column shown only for these (allowlist)
    hidden_info_values: List[str]  # Info values hidden in any protocol (Wi-Fi names)
    masked_headers: List[str]  # masked in followed streams even with content on
    masked_parameters: List[str]
    masked_schemes: List[str]


class TlsDecryption(BaseModel):
    """TLS decrypted with a key log sent with the upload (app/tls_keylog.py)."""

    keys: int  # usable key log lines
    decrypted_streams: int  # TCP streams with a protocol readable inside TLS


class ResponseSplit(BaseModel):
    """One server's response time split into network RTT and server time."""

    server: str
    protocols: List[str]
    network_ms: Optional[float] = None   # median TCP initial RTT towards it
    network_samples: int = 0
    server_ms: float                     # median response time on the wire
    server_p95_ms: float
    server_think_ms: Optional[float] = None  # response minus one round trip
    samples: int
    # fast | server | network | both | unknown (no TCP handshake seen)
    verdict: str


class ServiceTiming(BaseModel):
    """How long one TCP service takes to start answering, encrypted or not."""

    server: str
    port: int
    name: Optional[str] = None  # TLS SNI, when every client asked for the same one
    encrypted: bool = False
    responses: int
    median_ms: float
    p95_ms: float
    max_ms: float
    network_ms: Optional[float] = None  # median TCP round trip towards it


class ResponsePoint(BaseModel):
    service: int  # index in ResponseTimes.services
    t: float      # seconds since the start of the capture, first byte of the answer
    wait_ms: float
    stream_id: int
    frame: int


class ResponseTimes(BaseModel):
    services: List[ServiceTiming] = Field(default_factory=list)
    points: List[ResponsePoint] = Field(default_factory=list)
    total_points: int = 0  # before thinning ``points`` for the chart


class ConnectionTiming(BaseModel):
    """Where the time of one TCP connection went. None = not seen or not measurable."""

    stream_id: int
    client: str
    server: str
    port: int
    name: Optional[str] = None
    start_s: float  # SYN, from the start of the capture
    dns_ms: Optional[float] = None
    connect_ms: float
    tls_ms: Optional[float] = None
    wait_ms: Optional[float] = None     # every request added up, the unanswered one too
    receive_ms: Optional[float] = None
    total_ms: float
    answers: int = 0
    slowest_frame: Optional[int] = None  # answer that took longest to start
    outcome: Literal["ok", "refused", "no_answer", "tls_failed", "tls_no_answer", "unanswered"] = "ok"


class Waterfall(BaseModel):
    connections: List[ConnectionTiming] = Field(default_factory=list)  # slowest first
    total: int = 0  # connections measured, before the limit


ExpertSeverity = Literal["error", "warning", "note", "chat"]


class ExpertEntry(BaseModel):
    """One line of Wireshark's "Expert Information" (grouped by what it says)."""

    severity: ExpertSeverity
    group: str  # Sequence, Checksum, Malformed, Protocol, Security...
    summary: str
    count: int
    first_packet: int


class ResolvedName(BaseModel):
    """IP -> name learned from DNS answers in the capture (Resolved Addresses)."""

    address: str
    name: str


class Tunnel(BaseModel):
    """VPN/tunnel traffic identified passively (ESP, IKE, WireGuard, ...)."""

    type: str
    peer_a: str
    peer_b: str
    packets: int
    packets_a_to_b: int
    packets_b_to_a: int
    bytes: int
    bytes_a_to_b: int = 0
    bytes_b_to_a: int = 0
    duration_s: float = 0.0
    max_idle_s: float = 0.0  # longest gap between two packets of the tunnel
    handshakes: int = 0      # answered handshakes seen (IKE init, WireGuard, OpenVPN)


class IssueProof(BaseModel):
    """How anyone can check an issue on the same capture (analysis/proof.py)."""

    filter: str  # Wireshark display filter
    frames: int  # frames it matches
    first_frame: int
    last_frame: int
    # True when the filter covers only the first conversations of the issue.
    partial: bool = False
    command: str = ""  # tshark command that lists those frames
    # Those frames in equal slices of ``slot_s`` seconds from the start of the
    # capture; empty when it is too short.
    slots: List[int] = Field(default_factory=list)
    slot_s: Optional[float] = None


class Issue(BaseModel):
    """Common output of every detector (see CLAUDE.md conventions)."""

    id: str
    type: str
    severity: Severity
    title: str
    detail: str
    # English rendering of title/detail; the primary fields stay in Spanish.
    title_en: Optional[str] = None
    detail_en: Optional[str] = None
    conversation: Optional[str] = None
    evidence: Dict[str, object] = Field(default_factory=dict)
    proof: Optional[IssueProof] = None


class SessionInfo(BaseModel):
    """Handle of the investigation session created for this analysis (if any)."""

    id: str
    expires_at: float  # epoch seconds
    ttl_minutes: int
    content_allowed: bool


class QualityNote(BaseModel):
    """One limitation of the capture itself (not a network problem)."""

    code: str  # duplicate_frames | one_way | capture_drops | truncated_frames | midstream | malformed_packets | cut_short | tshark_crash
    severity: Literal["info", "warning"]
    title: str
    detail: str
    title_en: str
    detail_en: str


class CaptureQuality(BaseModel):
    """How far the capture can be trusted, assessed before reading the findings."""

    verdict: Literal["good", "fair", "poor"] = "good"
    duplicate_frames: int = 0
    duplicate_pct: float = 0.0
    truncated_frames: int = 0
    tcp_conversations_checked: int = 0  # conversations where one side ACKs the other
    one_way_conversations: int = 0
    midstream_conversations: int = 0  # already open when the capture started
    capture_drop_events: int = 0  # segments ACKed by the peer but missing from the capture
    skipped_packets: int = 0
    notes: List[QualityNote] = Field(default_factory=list)


class ConversationDigest(BaseModel):
    """How a TCP conversation behind a finding went (analysis/digest.py)."""

    stream_id: int
    issue_ids: List[str]  # findings that name it
    client: str  # address:port
    server: str
    first_frame: int
    last_frame: int
    start_s: float  # seconds since the start of the capture
    duration_s: float
    handshake: Literal["completed", "refused", "no_answer", "not_captured"]
    bytes_from_client: int
    bytes_from_server: int
    resent_by_client: int = 0  # retransmissions, already-ACKed data left out
    resent_by_server: int = 0
    first_resent_frame: Optional[int] = None
    answers: int = 0  # request -> answer turns measured
    slowest_answer_ms: Optional[float] = None
    slowest_answer_frame: Optional[int] = None
    silence_s: Optional[float] = None  # the longest one while it was open
    silence_frames: List[int] = Field(default_factory=list)  # before and after it
    silence_ended_by: Optional[Literal["client", "server"]] = None
    closed: Literal["fin", "rst", "open"] = "open"
    closed_by: Optional[Literal["client", "server"]] = None
    close_frame: Optional[int] = None
    close_after_data_s: Optional[float] = None  # since the last byte of data


class RuledOutCheck(BaseModel):
    """Something the capture shows to be fine ("ok"), or cannot tell about."""

    code: str  # loss, blocked, latency, server, receiver, mtu, dns, tls, dhcp, addresses
    status: Literal["ok", "one_way", "no_data"]
    seen: int = 0  # how much traffic of that kind there was
    value: Optional[float] = None  # the figure behind it: % of loss, ms...


class Meta(BaseModel):
    engine_version: str
    tshark_version: str
    analysis_duration_ms: int
    truncated_sections: List[str] = Field(default_factory=list)
    skipped_packets: int = 0  # malformed packets left out of the analysis


class AnalysisResult(BaseModel):
    file: FileInfo
    summary: Summary
    protocols: List[ProtocolStat]
    time_series: List[TimeSeriesPoint]
    conversations: Conversations
    tunnels: List[Tunnel]
    issues: List[Issue]
    packet_list: PacketList = Field(default_factory=PacketList)
    dns_queries: List[DnsQueryRow] = Field(default_factory=list)
    dhcp_leases: List[DhcpLeaseRow] = Field(default_factory=list)
    http_requests: List[HttpRequestRow] = Field(default_factory=list)
    service_response_times: List[ServiceResponseTime] = Field(default_factory=list)
    tls_sessions: List[TlsSession] = Field(default_factory=list)
    expert_info: List[ExpertEntry] = Field(default_factory=list)
    resolved_names: List[ResolvedName] = Field(default_factory=list)
    network_location: NetworkLocation = Field(default_factory=NetworkLocation)
    response_split: List[ResponseSplit] = Field(default_factory=list)
    response_times: ResponseTimes = Field(default_factory=ResponseTimes)
    # Per connection: DNS, connection set-up, TLS, waiting and receiving.
    waterfall: Waterfall = Field(default_factory=Waterfall)
    ruled_out: List[RuledOutCheck] = Field(default_factory=list)
    conversation_digests: List[ConversationDigest] = Field(default_factory=list)
    # "Decode As" rules the capture was analysed with (app/decode_as.py).
    decode_as: List[str] = Field(default_factory=list)
    tls_decryption: Optional[TlsDecryption] = None
    capture_quality: CaptureQuality = Field(default_factory=CaptureQuality)
    meta: Meta
    # Sorted frame numbers of frames duplicated by the capture. Kept in memory
    # with the session (never serialised) so packet queries can mark them.
    _duplicate_frames: Any = PrivateAttr(default=None)

    @field_validator("decode_as")
    @classmethod
    def _valid_decode_as(cls, value: List[str]) -> List[str]:
        # Also checked when a client sends a result back (/report, sessions).
        from .decode_as import parse_rules
        return parse_rules(value)

    # None when sessions are disabled or the analysis ran in another process.
    session: Optional[SessionInfo] = None


class TwoPointCapture(BaseModel):
    """One of the two captures compared by /compare-points."""

    name: str
    packets: int
    start_epoch: Optional[float] = None
    end_epoch: Optional[float] = None
    # Frames that crash tshark and whose headers could not be read either: they are
    # not compared, so at the other point their pair may look lost.
    unreadable_frames: List[int] = Field(default_factory=list)


class TwoPointDirection(BaseModel):
    """Packets of one direction: seen at the first point, and how many reached the second."""

    sent: int
    received: int
    lost: int
    # Median one-way delay of the stretch between the points (clock offset removed).
    delay_ms: Optional[float] = None


class TwoPointFlow(BaseModel):
    """A conversation seen at both points."""

    label: str
    a_to_b: Optional[TwoPointDirection] = None
    b_to_a: Optional[TwoPointDirection] = None
    lost: int = 0
    # Routers between the points (TTL lost from A to B).
    hops: Optional[int] = None
    # nat, mss, wscale_removed, dscp, seq_rewritten
    changes: List[str] = Field(default_factory=list)
    # How the conversation looks at the other point when NAT changes it.
    translated: Optional[str] = None


class TwoPointOnlyFlow(BaseModel):
    """A conversation seen at one point only, inside the time both captures cover."""

    label: str
    packets: int
    # TCP with only connection attempts (SYN): typical of a block between the points.
    syn_only: bool = False


class TwoPointResult(BaseModel):
    """Where packets get lost between two capture points (POST /compare-points)."""

    point_a: TwoPointCapture
    point_b: TwoPointCapture
    matched_packets: int = 0
    # Point B clock minus point A clock, in seconds.
    clock_offset_s: Optional[float] = None
    # both_directions, one_direction or none (nothing matched).
    offset_method: str = "none"
    overlap_s: float = 0.0
    delay_ms: Optional[float] = None
    lost_a_to_b: int = 0
    lost_b_to_a: int = 0
    flows: List[TwoPointFlow] = Field(default_factory=list)
    only_a: List[TwoPointOnlyFlow] = Field(default_factory=list)
    only_b: List[TwoPointOnlyFlow] = Field(default_factory=list)
    # True when a capture had more packets than TWO_POINTS_MAX_PACKETS.
    truncated: bool = False
