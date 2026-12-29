"""Runtime configuration, overridable via environment variables.

A `backend/.env` file (see .env.example) is loaded first, so credentials like
ANTHROPIC_API_KEY can live there instead of the shell environment.
"""
from __future__ import annotations

import ipaddress
import os
import tempfile
from pathlib import Path
from typing import List, Tuple

from dotenv import load_dotenv

# backend/.env — anchored to this file so it works regardless of cwd.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# Explicit tshark binary location; auto-discovered when unset.
TSHARK_PATH_ENV = "TSHARK_PATH"

# Upload / execution limits.
MAX_UPLOAD_MB = _int_env("MAX_UPLOAD_MB", 200)
MAX_DECOMPRESSED_MB = _int_env("MAX_DECOMPRESSED_MB", 500)
# Analysis sent back by the web app for the PDF report and the AI diagnosis. At
# the default MAX_* caps (20,000 conversations, 20,000 DNS queries...) it stays
# under 40 MB.
MAX_ANALYSIS_JSON_MB = _int_env("MAX_ANALYSIS_JSON_MB", 64)
TSHARK_TIMEOUT_S = _int_env("TSHARK_TIMEOUT_S", 300)
# Packets that make tshark itself crash are left out and the rest is analysed
# (app/crash_repair.py). With more than these, the capture is refused (0 = always).
TSHARK_MAX_CRASH_PACKETS = _int_env("TSHARK_MAX_CRASH_PACKETS", 10)
# TLS key log (SSLKEYLOGFILE) sent with the upload (app/tls_keylog.py)
MAX_TLS_KEYLOG_KB = _int_env("MAX_TLS_KEYLOG_KB", 5120)
API_TOKENS: List[str] = [
    token.strip()
    for token in os.environ.get("API_TOKENS", "").split(",")
    if token.strip()
]
# One-time login codes (app/login_link.py): the start scripts open the browser
# with one, and the web app exchanges it for the first token of API_TOKENS.
LOGIN_LINK_DIR = os.environ.get(
    "LOGIN_LINK_DIR",
    os.path.join(tempfile.gettempdir(), "pcapanalyzer", "login"),
)
LOGIN_LINK_TTL_S = _int_env("LOGIN_LINK_TTL_S", 300)
API_MAX_REQUESTS_PER_MINUTE = _int_env("API_MAX_REQUESTS_PER_MINUTE", 30)
API_MAX_JOBS_PER_TOKEN = _int_env("API_MAX_JOBS_PER_TOKEN", 2)
# Abuse/cost guards (0 disables a limit). The IP limit runs before auth so
# unauthenticated floods and bots are throttled; the LLM caps are hard daily
# ceilings on paid Anthropic calls, per principal and across the whole service.
IP_MAX_REQUESTS_PER_MINUTE = _int_env("IP_MAX_REQUESTS_PER_MINUTE", 120)
IP_MAX_UPLOADS_PER_MINUTE = _int_env("IP_MAX_UPLOADS_PER_MINUTE", 6)
# Proxies between the client and the app that append to X-Forwarded-For
# (0 = the last entry is the client, as with the bundled nginx; Render behind
# Cloudflare appends two: the Cloudflare edge and Render's own proxy).
TRUSTED_PROXY_HOPS = _int_env("TRUSTED_PROXY_HOPS", 0)
# Peers allowed to set X-Forwarded-For (comma-separated addresses or CIDR
# networks). A request from any other address is counted by its own address
# and its X-Forwarded-For is ignored, so a client that reaches the backend
# directly cannot pick its rate-limit bucket. The default covers the bundled
# nginx (Docker network), a proxy on the same machine and private networks;
# "*" trusts every peer (the behaviour before this setting existed).
TRUSTED_PROXIES = os.environ.get(
    "TRUSTED_PROXIES",
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7",
).strip()
for _proxy in TRUSTED_PROXIES.split(","):
    if _proxy.strip() not in ("", "*"):
        try:
            ipaddress.ip_network(_proxy.strip(), strict=False)
        except ValueError:
            raise ValueError("TRUSTED_PROXIES: %r is not an address or network." % _proxy.strip())


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


# Daily AI spending caps in euros (0 disables one), per principal and across
# the whole service. The cost is estimated from the tokens each model call
# reports (app/pricing.py) and checked before every question and before each
# model call of an investigation: the question that crosses the cap finishes
# its answer without further tool calls, and the next one is refused.
LLM_MAX_EUR_PER_DAY = _float_env("LLM_MAX_EUR_PER_DAY", 2.0)
LLM_MAX_EUR_PER_DAY_GLOBAL = _float_env("LLM_MAX_EUR_PER_DAY_GLOBAL", 10.0)
# Anthropic bills in US dollars. ECB reference rate on 2026-12-10: 1 EUR =
# 1.0855 USD (https://www.bancaditalia.it/compiti/operazioni-cambi/cambio/cambi_rif_20261210).
EUR_PER_USD = _float_env("EUR_PER_USD", 0.92)
if EUR_PER_USD <= 0:
    raise ValueError("EUR_PER_USD must be greater than 0.")
# Optional caps on the number of questions per day (0 = off, the default:
# the euro caps above replace them).
LLM_MAX_CALLS_PER_DAY = _int_env("LLM_MAX_CALLS_PER_DAY", 0)
LLM_MAX_CALLS_PER_DAY_GLOBAL = _int_env("LLM_MAX_CALLS_PER_DAY_GLOBAL", 0)

# Investigation sessions and the AI agent
# (see docs/superpowers/specs/2026-11-01-ai-investigation-agent-design.md).
# The capture is kept encrypted on local disk while the user investigates it;
# the key only lives in process memory. Every cap below is a hard ceiling.
SESSIONS_ENABLED = os.environ.get("SESSIONS_ENABLED", "1").lower() in ("1", "true", "yes")
SESSION_DIR = os.environ.get(
    "SESSION_DIR",
    os.path.join(tempfile.gettempdir(), "pcapanalyzer", "sessions"),
)
SESSION_TTL_MINUTES = _int_env("SESSION_TTL_MINUTES", 60)
MAX_SESSIONS = _int_env("MAX_SESSIONS", 20)
MAX_SESSION_BYTES = _int_env("MAX_SESSION_BYTES", 2 * 1024 ** 3)
SESSION_MAX_TOKENS = _int_env("SESSION_MAX_TOKENS", 2_000_000)
TOOL_TIMEOUT_S = _int_env("TOOL_TIMEOUT_S", 30)
TOOL_MAX_ROWS = _int_env("TOOL_MAX_ROWS", 200)
TOOL_MAX_OUTPUT_BYTES = _int_env("TOOL_MAX_OUTPUT_BYTES", 65536)
AGENT_MAX_TOOL_CALLS = _int_env("AGENT_MAX_TOOL_CALLS", 25)
AGENT_MAX_MODEL_CALLS = _int_env("AGENT_MAX_MODEL_CALLS", 20)
AGENT_TASK_BUDGET_TOKENS = _int_env("AGENT_TASK_BUDGET_TOKENS", 60_000)
# After each answer, the packets and filters it cites are run on the capture.
AGENT_CHECK_TIMEOUT_S = _int_env("AGENT_CHECK_TIMEOUT_S", 45)
AGENT_CHECK_MAX_MARKS = _int_env("AGENT_CHECK_MAX_MARKS", 60)
AGENT_WORKERS = _int_env("AGENT_WORKERS", 2)
AGENT_EFFORT = os.environ.get("AGENT_EFFORT", "high").strip().lower()
if AGENT_EFFORT not in {"low", "medium", "high", "xhigh", "max"}:
    raise ValueError("AGENT_EFFORT must be one of low, medium, high, xhigh, max.")
AGENT_COMPACT_TOKENS = _int_env("AGENT_COMPACT_TOKENS", 150_000)
# stream_detail parses the whole flow (metrics must cover it); this bounds RAM, not rows.
TOOL_STREAM_MAX_BYTES = _int_env("TOOL_STREAM_MAX_BYTES", 64 * 1024 * 1024)
AGENT_PARALLEL_TOOLS = _int_env("AGENT_PARALLEL_TOOLS", 4)
if AGENT_TASK_BUDGET_TOKENS < 20_000:
    raise ValueError("AGENT_TASK_BUDGET_TOKENS must be at least 20000 (API minimum).")
# Interactive API docs expose the full schema to scanners; off unless asked.
DOCS_ENABLED = os.environ.get("DOCS_ENABLED", "").lower() in ("1", "true", "yes")

# Built web app (frontend/dist) served by the backend itself, for installs
# without Docker (start-local.sh). Empty: API only, nginx serves the web.
FRONTEND_DIST = os.environ.get("FRONTEND_DIST", "").strip()

# Shared SaaS infrastructure. Supabase mode is enabled explicitly and requires
# Auth, Postgres, and a private Storage bucket.
AUTH_MODE = os.environ.get("AUTH_MODE", "token").strip().lower()
if AUTH_MODE not in {"token", "supabase"}:
    raise ValueError("AUTH_MODE must be either 'token' or 'supabase'.")
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "")
SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
SUPABASE_DB_URL = os.environ.get("SUPABASE_DB_URL", "")
SUPABASE_JWT_SECRET = os.environ.get("SUPABASE_JWT_SECRET", "")
SUPABASE_STORAGE_BUCKET = os.environ.get("SUPABASE_STORAGE_BUCKET", "pcap-captures")
SUPABASE_ENABLED = AUTH_MODE == "supabase"

# Notice of a new release: one anonymous request to GitHub, at most every
# UPDATE_CHECK_HOURS and only while someone has the app open (app/updates.py).
# Never in the hosted mode, where the user is not the one who updates.
UPDATE_CHECK = (
    os.environ.get("UPDATE_CHECK", "1").strip().lower() in ("1", "true", "yes")
    and not SUPABASE_ENABLED
)
UPDATE_CHECK_HOURS = _float_env("UPDATE_CHECK_HOURS", 24)
UPDATE_CHECK_RETRY_HOURS = _float_env("UPDATE_CHECK_RETRY_HOURS", 1)  # after a failure
UPDATE_CHECK_TIMEOUT_S = _float_env("UPDATE_CHECK_TIMEOUT_S", 5)

# CORS origins for the future React frontend (comma-separated).
CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "CORS_ORIGINS", "http://localhost:5173,http://localhost:3000"
    ).split(",")
    if origin.strip()
]

# Issue-detection thresholds (see CLAUDE.md: >2% retransmissions is critical).
RETRANS_MIN_PACKETS = _int_env("RETRANS_MIN_PACKETS", 5)   # ignore tiny conversations
RETRANS_WARN_PCT = float(os.environ.get("RETRANS_WARN_PCT", 1.0))
# A single retransmission is routine (one RTO); a short conversation would turn it
# into a high percentage, so at least this many are needed to report anything.
RETRANS_MIN_COUNT = _int_env("RETRANS_MIN_COUNT", 2)
RETRANS_CRIT_PCT = float(os.environ.get("RETRANS_CRIT_PCT", 2.0))
# "Critical" also needs this many retransmissions: in a short conversation two
# RTO resends already exceed 2% but are weak evidence of real packet loss.
RETRANS_CRIT_MIN_COUNT = _int_env("RETRANS_CRIT_MIN_COUNT", 5)
SYN_RST_MAX_DELAY_S = float(os.environ.get("SYN_RST_MAX_DELAY_S", 1.0))
DNS_SLOW_THRESHOLD_S = float(os.environ.get("DNS_SLOW_THRESHOLD_S", 0.5))
DNS_NXDOMAIN_MIN = _int_env("DNS_NXDOMAIN_MIN", 3)
TCP_HANDSHAKE_SLOW_S = float(os.environ.get("TCP_HANDSHAKE_SLOW_S", 0.5))
MSS_LOW_THRESHOLD = _int_env("MSS_LOW_THRESHOLD", 1300)
PMTUD_MIN_FULLSIZE_RETRANS = _int_env("PMTUD_MIN_FULLSIZE_RETRANS", 3)
FRAG_HIGH_PCT = float(os.environ.get("FRAG_HIGH_PCT", 5.0))
# IPsec packets fragmented after encryption before it becomes a warning
# (any lost fragment is always a warning).
IPSEC_FRAG_MIN = _int_env("IPSEC_FRAG_MIN", 3)
# Tunnel MTU (phase 2). Encapsulation overhead per tunnel type when the
# capture cannot measure it (encrypted ESP, WireGuard): ESP in tunnel mode
# takes 54-77 bytes depending on the cipher (73 = AES-CBC + SHA1-96 with
# maximum padding), NAT-T adds an 8-byte UDP header, GRE 24 (no key),
# WireGuard over IPv4 60.
TUNNEL_OVERHEAD_ESP = _int_env("TUNNEL_OVERHEAD_ESP", 73)
TUNNEL_OVERHEAD_NAT_T = _int_env("TUNNEL_OVERHEAD_NAT_T", 8)
TUNNEL_OVERHEAD_GRE = _int_env("TUNNEL_OVERHEAD_GRE", 24)
TUNNEL_OVERHEAD_WIREGUARD = _int_env("TUNNEL_OVERHEAD_WIREGUARD", 60)
# Path MTU assumed for a tunnel with no ICMP or fragmentation evidence (only
# for the MSS check of TCP seen inside the tunnel, reported as info).
TUNNEL_PATH_MTU_DEFAULT = _int_env("TUNNEL_PATH_MTU_DEFAULT", 1500)
# Outer packets with DF set are tracked from this size, and DF packets that do
# not fit the path become a warning from this many (or if they keep coming
# after the ICMP Fragmentation Needed).
TUNNEL_DF_TRACK_MIN_LEN = _int_env("TUNNEL_DF_TRACK_MIN_LEN", 576)
TUNNEL_DF_MIN = _int_env("TUNNEL_DF_MIN", 3)
ESP_ONE_WAY_MIN = _int_env("ESP_ONE_WAY_MIN", 3)
IKE_NO_RESPONSE_MIN = _int_env("IKE_NO_RESPONSE_MIN", 2)
# WireGuard / OpenVPN handshake requests with no answer before reporting it.
TUNNEL_HANDSHAKE_NO_RESPONSE_MIN = _int_env("TUNNEL_HANDSHAKE_NO_RESPONSE_MIN", 2)
# Renegotiation: at least this many answered handshakes on one tunnel, at an
# average interval below TUNNEL_RENEGOTIATION_MAX_INTERVAL_S (WireGuard rekeys
# every 120 s by design, IKE usually every hours).
TUNNEL_RENEGOTIATION_MIN = _int_env("TUNNEL_RENEGOTIATION_MIN", 4)
TUNNEL_RENEGOTIATION_MAX_INTERVAL_S = float(os.environ.get("TUNNEL_RENEGOTIATION_MAX_INTERVAL_S", 60.0))
TOP_TALKERS_LIMIT = _int_env("TOP_TALKERS_LIMIT", 10)

# AI layer (Fase 3). Credentials come from the environment (ANTHROPIC_API_KEY
# or an `ant auth login` profile); only the model and limits live here.
LLM_MODEL = os.environ.get("LLM_MODEL", "claude-opus-5-5")
LLM_MAX_TOKENS = _int_env("LLM_MAX_TOKENS", 4096)
LLM_TIMEOUT_S = _int_env("LLM_TIMEOUT_S", 120)
# Demo mode: deterministic fake AI responses, no API calls or credentials.
LLM_DEMO = os.environ.get("LLM_DEMO", "").lower() in ("1", "true", "yes")

# Prompt-cache TTLs of the investigation agent (app/agent/runner.py).
# PREFIX covers the tool definitions and the system prompt, MESSAGES the
# breakpoint on the last user message. The API renders tools -> system ->
# messages and rejects a 1-hour entry placed after a 5-minute one, so the
# prefix TTL can never be shorter than the messages TTL.
CACHE_TTLS = ("5m", "1h")


def parse_cache_ttls(prefix: str, messages: str) -> Tuple[str, str]:
    """Validate the two cache TTLs; raise ValueError with a clear message otherwise."""
    prefix, messages = prefix.strip().lower(), messages.strip().lower()
    for name, value in (("CACHE_TTL_PREFIX", prefix), ("CACHE_TTL_MESSAGES", messages)):
        if value not in CACHE_TTLS:
            raise ValueError('%s must be "5m" or "1h" (got %r).' % (name, value))
    if CACHE_TTLS.index(prefix) < CACHE_TTLS.index(messages):
        raise ValueError(
            "CACHE_TTL_PREFIX (%s) cannot be shorter than CACHE_TTL_MESSAGES (%s): "
            "the API rejects a 1h cache entry after a 5m one." % (prefix, messages)
        )
    return prefix, messages


CACHE_TTL_PREFIX, CACHE_TTL_MESSAGES = parse_cache_ttls(
    os.environ.get("CACHE_TTL_PREFIX", "1h"), os.environ.get("CACHE_TTL_MESSAGES", "5m")
)
# One JSON log line per model call with token counts only (never content).
LOG_USAGE = os.environ.get("LOG_USAGE", "").lower() in ("1", "true", "yes")

# Async analysis queue (Fase 4): in-process worker pool for large captures.
ANALYZE_WORKERS = _int_env("ANALYZE_WORKERS", 2)
MAX_QUEUED_JOBS = _int_env("MAX_QUEUED_JOBS", 4)
MAX_PENDING_CAPTURE_BYTES = _int_env("MAX_PENDING_CAPTURE_BYTES", 1024 * 1024 * 1024)
MAX_RETAINED_JOBS = _int_env("MAX_RETAINED_JOBS", 20)
JOB_TTL_S = _int_env("JOB_TTL_S", 3600)

# Bounded in-memory analysis state.
MAX_CONVERSATIONS = _int_env("MAX_CONVERSATIONS", 20000)
MAX_TRACKED_TALKERS = _int_env("MAX_TRACKED_TALKERS", 20000)
MAX_TIME_SERIES_BUCKETS = _int_env("MAX_TIME_SERIES_BUCKETS", 100000)
MAX_DNS_TRANSACTIONS = _int_env("MAX_DNS_TRANSACTIONS", 20000)
MAX_HTTP_REQUESTS = _int_env("MAX_HTTP_REQUESTS", 10000)
MAX_TLS_SESSIONS = _int_env("MAX_TLS_SESSIONS", 10000)
MAX_TLS_ALERTS = _int_env("MAX_TLS_ALERTS", 5000)
MAX_TLS_CERTS = _int_env("MAX_TLS_CERTS", 2000)
MAX_FRAGMENT_GROUPS = _int_env("MAX_FRAGMENT_GROUPS", 20000)
MAX_TUNNEL_DF_SIZES = _int_env("MAX_TUNNEL_DF_SIZES", 512)
MAX_ICMP_EVENTS = _int_env("MAX_ICMP_EVENTS", 5000)
MAX_DHCP_TRANSACTIONS = _int_env("MAX_DHCP_TRANSACTIONS", 10000)
MAX_DHCP_SERVERS = _int_env("MAX_DHCP_SERVERS", 64)
MAX_DHCP_SERVER_CLIENTS = _int_env("MAX_DHCP_SERVER_CLIENTS", 1000)
MAX_IPV6_ROUTERS = _int_env("MAX_IPV6_ROUTERS", 64)
MAX_RADIUS_TRANSACTIONS = _int_env("MAX_RADIUS_TRANSACTIONS", 20000)
MAX_EAPOL_SESSIONS = _int_env("MAX_EAPOL_SESSIONS", 10000)
MAX_WINAUTH_SERVERS = _int_env("MAX_WINAUTH_SERVERS", 256)
MAX_WINAUTH_CLIENTS = _int_env("MAX_WINAUTH_CLIENTS", 1000)
# Where the capture was plugged in (analysis/topology.py)
MAX_TOPOLOGY_NEIGHBORS = _int_env("MAX_TOPOLOGY_NEIGHBORS", 32)
MAX_TOPOLOGY_GATEWAY_MACS = _int_env("MAX_TOPOLOGY_GATEWAY_MACS", 64)
MAX_TOPOLOGY_DHCP_ADDRESSES = _int_env("MAX_TOPOLOGY_DHCP_ADDRESSES", 16)
# Frames between private and public addresses needed to name a gateway MAC.
TOPOLOGY_GATEWAY_MIN_PACKETS = _int_env("TOPOLOGY_GATEWAY_MIN_PACKETS", 10)
# Network instability (analysis/stability.py)
MAX_STABILITY_GROUPS = _int_env("MAX_STABILITY_GROUPS", 256)
MAX_FHRP_HOLDER_CHANGES = _int_env("MAX_FHRP_HOLDER_CHANGES", 200)
# STP Topology Change flags repeat for up to max age + forward delay (35 s by
# default): events closer than this belong to the same change.
STP_TC_EPISODE_GAP_S = float(os.environ.get("STP_TC_EPISODE_GAP_S", 40))
STP_TC_WARN_EPISODES = _int_env("STP_TC_WARN_EPISODES", 3)   # repeated changes -> warning
FHRP_FLAP_MIN_CHANGES = _int_env("FHRP_FLAP_MIN_CHANGES", 3)  # active router changes -> warning
OSPF_ADJACENCY_GAP_S = float(os.environ.get("OSPF_ADJACENCY_GAP_S", 60))
OSPF_FLAP_MIN_ADJACENCIES = _int_env("OSPF_FLAP_MIN_ADJACENCIES", 2)  # per router -> warning
OSPF_LSU_MIN = _int_env("OSPF_LSU_MIN", 5)  # LS Updates worth an info note
ROUTING_LOOP_WINDOW_S = float(os.environ.get("ROUTING_LOOP_WINDOW_S", 2.0))
ROUTING_LOOP_TRACK = _int_env("ROUTING_LOOP_TRACK", 4096)  # recent packet identities
ROUTING_LOOP_MIN_COPIES = _int_env("ROUTING_LOOP_MIN_COPIES", 3)  # copies, each with lower TTL
ROUTING_LOOP_CRIT_PACKETS = _int_env("ROUTING_LOOP_CRIT_PACKETS", 20)  # looping packets -> critical
# Response time of any TCP service (analysis/turns.py). Provisional.
TURN_SLOW_S = float(os.environ.get("TURN_SLOW_S", 1.0))  # server share of a slow answer
TURN_MIN_SLOW = _int_env("TURN_MIN_SLOW", 3)
TURN_MIN_SLOW_SHARE = float(os.environ.get("TURN_MIN_SLOW_SHARE", 0.3))
TURN_LONG_POLL_S = float(os.environ.get("TURN_LONG_POLL_S", 20))  # longer: waiting for news
TURN_MAX_WAIT_S = float(os.environ.get("TURN_MAX_WAIT_S", 300))
TURN_UNPROMPTED_S = float(os.environ.get("TURN_UNPROMPTED_S", 1.0))
TURN_MAX_UNPROMPTED_SHARE = float(os.environ.get("TURN_MAX_UNPROMPTED_SHARE", 0.2))
TURN_BUSY_S = float(os.environ.get("TURN_BUSY_S", 0.05))  # an answer still arriving
MAX_TURN_SERVICES = _int_env("MAX_TURN_SERVICES", 2000)
MAX_TURN_SAMPLES = _int_env("MAX_TURN_SAMPLES", 100000)
MAX_TURN_ROWS = _int_env("MAX_TURN_ROWS", 20)
MAX_TURN_POINTS = _int_env("MAX_TURN_POINTS", 1500)
# Where the time of each connection went (analysis/waterfall.py).
MAX_WATERFALL_ROWS = _int_env("MAX_WATERFALL_ROWS", 40)
MAX_DNS_ANSWER_ADDRESSES = _int_env("MAX_DNS_ANSWER_ADDRESSES", 16)
WATERFALL_DNS_GAP_S = float(os.environ.get("WATERFALL_DNS_GAP_S", 2.0))  # answer -> SYN, at most
WATERFALL_UNANSWERED_S = float(os.environ.get("WATERFALL_UNANSWERED_S", 1.0))

# "Ruled out" list (analysis/ruled_out.py): traffic needed before saying it is fine.
RULED_OUT_MIN_PACKETS = _int_env("RULED_OUT_MIN_PACKETS", 100)
RULED_OUT_LOSS_PCT = float(os.environ.get("RULED_OUT_LOSS_PCT", 0.5))
RULED_OUT_MIN_ANSWERS = _int_env("RULED_OUT_MIN_ANSWERS", 5)
RULED_OUT_MTU_BYTES = _int_env("RULED_OUT_MTU_BYTES", 100000)

# Network or server? (analysis/response_split.py)
MAX_NETAPP_SERVERS = _int_env("MAX_NETAPP_SERVERS", 500)
MAX_NETAPP_SAMPLES = _int_env("MAX_NETAPP_SAMPLES", 2000)   # per server and protocol
MAX_NETAPP_ROWS = _int_env("MAX_NETAPP_ROWS", 20)
NETAPP_MIN_SAMPLES = _int_env("NETAPP_MIN_SAMPLES", 3)      # responses needed for a row
NETAPP_SLOW_MS = float(os.environ.get("NETAPP_SLOW_MS", 300))  # median response worth a look
NETAPP_NET_SLOW_MS = float(os.environ.get("NETAPP_NET_SLOW_MS", 150))  # median RTT that is slow
NETAPP_RATIO = float(os.environ.get("NETAPP_RATIO", 3))     # server time >= 3 x RTT -> server
# "Decode As" rules sent with the upload (app/decode_as.py)
MAX_DECODE_AS_RULES = _int_env("MAX_DECODE_AS_RULES", 8)
MAX_ISSUES = _int_env("MAX_ISSUES", 5000)
# Issues (worst first) that get a display filter with its frames counted by an
# extra tshark pass. 0 turns that pass off.
PROOF_MAX_ISSUES = _int_env("PROOF_MAX_ISSUES", 100)
# Slices of the capture in which the frames of each issue are counted (0 = off).
PROOF_TIME_SLOTS = _int_env("PROOF_TIME_SLOTS", 30)
PROOF_MIN_DURATION_S = float(os.environ.get("PROOF_MIN_DURATION_S", 0.01))
TCP_ZERO_WINDOW_MIN_EVENTS = _int_env("TCP_ZERO_WINDOW_MIN_EVENTS", 3)
# TCP analysis flags (Wireshark "SEQ/ACK analysis"). Counts are per conversation.
TCP_DUP_ACK_MIN = _int_env("TCP_DUP_ACK_MIN", 5)             # duplicate ACKs -> loss/reorder
TCP_OUT_OF_ORDER_MIN = _int_env("TCP_OUT_OF_ORDER_MIN", 5)   # reordered segments
TCP_LOST_SEGMENT_MIN = _int_env("TCP_LOST_SEGMENT_MIN", 1)   # "previous segment not captured"
TCP_WINDOW_FULL_MIN = _int_env("TCP_WINDOW_FULL_MIN", 3)     # sender filled the receive window
TCP_RESET_MIN_CONVS = _int_env("TCP_RESET_MIN_CONVS", 3)     # conversations reset after being established
# TCP options missing in the handshake (detectors/tcp_options.py). Without window
# scaling a direction carries at most 64 KB per round trip; it is worth a
# warning when that ceiling is low and the conversation moves real data.
TCPOPT_CEILING_MBPS = float(os.environ.get("TCPOPT_CEILING_MBPS", 20.0))
TCPOPT_MIN_BYTES = _int_env("TCPOPT_MIN_BYTES", 500_000)
# Without SACK a loss costs more: only reported when there are retransmissions.
TCPOPT_SACK_MIN_RETRANS = _int_env("TCPOPT_SACK_MIN_RETRANS", 5)
# Time lost between packets (analysis/pauses.py). Provisional: synthetic captures.
IDLE_CUT_MIN_S = float(os.environ.get("IDLE_CUT_MIN_S", 60.0))  # silence that counts as idle
IDLE_CUT_RESET_WINDOW_S = float(os.environ.get("IDLE_CUT_RESET_WINDOW_S", 5.0))
IDLE_CUT_MIN_UNANSWERED = _int_env("IDLE_CUT_MIN_UNANSWERED", 3)  # segments with no answer at all
DELACK_MIN_S = float(os.environ.get("DELACK_MIN_S", 0.1))  # ACK wait beyond the round trip
DELACK_MAX_S = float(os.environ.get("DELACK_MAX_S", 0.55))
DELACK_RELEASE_S = float(os.environ.get("DELACK_RELEASE_S", 0.005))  # data right after the ACK
DELACK_MIN_STALLS = _int_env("DELACK_MIN_STALLS", 5)
OUTAGE_MIN_S = float(os.environ.get("OUTAGE_MIN_S", 2.0))
OUTAGE_MIN_COUNT = max(3, _int_env("OUTAGE_MIN_COUNT", 3))
OUTAGE_MAX_JITTER = float(os.environ.get("OUTAGE_MAX_JITTER", 0.1))  # deviation / period
OUTAGE_MIN_BUSY_SHARE = float(os.environ.get("OUTAGE_MIN_BUSY_SHARE", 0.7))
OUTAGE_MIN_MISSING_PACKETS = _int_env("OUTAGE_MIN_MISSING_PACKETS", 50)
OUTAGE_MIN_CONVS = _int_env("OUTAGE_MIN_CONVS", 2)
MAX_OUTAGE_GAPS = _int_env("MAX_OUTAGE_GAPS", 1000)
# SYN never answered (no SYN-ACK, no RST): silent drop. A conversation counts
# once its SYN was retried, or once the capture went on this long after it
# (a SYN in the last moments of a capture proves nothing).
SYN_UNANSWERED_MIN_SYNS = _int_env("SYN_UNANSWERED_MIN_SYNS", 2)
SYN_UNANSWERED_MIN_WAIT_S = float(os.environ.get("SYN_UNANSWERED_MIN_WAIT_S", 3.0))
# Client resets the SYN-ACK: RST from the SYN sender this soon after the SYN-ACK.
SYNACK_RST_MAX_DELAY_S = float(os.environ.get("SYNACK_RST_MAX_DELAY_S", 1.0))
# ICMP errors: a single unreachable is already a signal; TTL exceeded needs a pattern.
ICMP_UNREACHABLE_MIN = _int_env("ICMP_UNREACHABLE_MIN", 1)
ICMP_TTL_EXCEEDED_MIN = _int_env("ICMP_TTL_EXCEEDED_MIN", 5)
# Port unreachable for a UDP packet from a port <= this to one above it is a
# late reply (DNS, QUIC) to a socket the host had closed: info, not a warning.
ICMP_LATE_REPLY_SERVICE_PORT_MAX = _int_env("ICMP_LATE_REPLY_SERVICE_PORT_MAX", 1023)
MAX_ARP_CLAIMS = _int_env("MAX_ARP_CLAIMS", 20000)
MAX_ARP_MACS_PER_IP = _int_env("MAX_ARP_MACS_PER_IP", 32)
# --- Security analysis (analysis/security.py and its detectors) ---
# Port scan: distinct ports probed on one host, or distinct hosts probed on one
# port, with at most SCAN_MAX_ANSWERED_PCT of the probes answered by a SYN-ACK.
SCAN_MIN_PORTS = _int_env("SCAN_MIN_PORTS", 20)
SCAN_MIN_HOSTS = _int_env("SCAN_MIN_HOSTS", 20)
SCAN_MAX_ANSWERED_PCT = float(os.environ.get("SCAN_MAX_ANSWERED_PCT", 50.0))
# ARP spoofing: one MAC claiming at least this many IPs, one of them also
# claimed by another MAC.
ARP_SPOOF_MIN_IPS = _int_env("ARP_SPOOF_MIN_IPS", 2)
MAX_SECURITY_ENTRIES = _int_env("MAX_SECURITY_ENTRIES", 5000)
MAX_SCAN_PROBES_PER_SOURCE = _int_env("MAX_SCAN_PROBES_PER_SOURCE", 20000)
MAX_SECURITY_HOSTS_LISTED = _int_env("MAX_SECURITY_HOSTS_LISTED", 20)
# ARP storm (detectors/arp_storm.py): ARP requests per second on the segment and
# how many seconds must reach that rate before it is reported.
ARP_STORM_RATE_PER_S = _int_env("ARP_STORM_RATE_PER_S", 20)
ARP_STORM_MIN_SECONDS = _int_env("ARP_STORM_MIN_SECONDS", 3)
MAX_ARP_STORM_SENDERS = _int_env("MAX_ARP_STORM_SENDERS", 2000)
MAX_ARP_STORM_TARGETS = _int_env("MAX_ARP_STORM_TARGETS", 50000)
MAX_EXPERT_ENTRIES = _int_env("MAX_EXPERT_ENTRIES", 500)       # per severity band (see engine)
MAX_ICMP_ERROR_GROUPS = _int_env("MAX_ICMP_ERROR_GROUPS", 500)
MAX_RESOLVED_NAMES = _int_env("MAX_RESOLVED_NAMES", 5000)

# Packet list returned to the UI (Wireshark-style view), capped for size.
PACKET_LIST_MAX = _int_env("PACKET_LIST_MAX", 1000)

# --- Application-layer detectors (detectors/http_errors.py) ---
HTTP_SLOW_THRESHOLD_S = float(os.environ.get("HTTP_SLOW_THRESHOLD_S", 1.0))
HTTP_5XX_MIN = _int_env("HTTP_5XX_MIN", 1)
HTTP_4XX_MIN = _int_env("HTTP_4XX_MIN", 5)
# "Mostly failing": this share of at least this many responses raises the severity.
HTTP_ERROR_CRIT_PCT = float(os.environ.get("HTTP_ERROR_CRIT_PCT", 50.0))
HTTP_ERROR_CRIT_MIN_RESPONSES = _int_env("HTTP_ERROR_CRIT_MIN_RESPONSES", 5)
# Disguised downloads: clear-text HTTP responses whose body starts with "MZ"
# (Windows executable) while the URL or Content-Type claim something else. The
# body is checked by a tshark display filter, so its bytes never reach Python.
# Bodies shorter than a DOS header are ignored (a text file can start with "MZ").
DISGUISED_EXE_MIN_BYTES = _int_env("DISGUISED_EXE_MIN_BYTES", 64)
MAX_EXECUTABLE_DOWNLOADS = _int_env("MAX_EXECUTABLE_DOWNLOADS", 200)
# DISCOVER/REQUEST attempts from one MAC before "no answer" is reported: a capture
# on another host sees a neighbour's broadcast but not the unicast OFFER/ACK.
DHCP_NO_RESPONSE_MIN_ATTEMPTS = _int_env("DHCP_NO_RESPONSE_MIN_ATTEMPTS", 2)

# --- Server certificates (detectors/tls_certificates.py) ---
# Margin for the capturing host's clock before a certificate counts as expired
# or not yet valid.
TLS_CERT_CLOCK_SKEW_S = _int_env("TLS_CERT_CLOCK_SKEW_S", 300)
# Captures dated before this (epoch seconds; 2001-01-01) come from a device
# whose clock was never set: validity dates are not checked against them.
TLS_CERT_MIN_CAPTURE_EPOCH = _int_env("TLS_CERT_MIN_CAPTURE_EPOCH", 978307200)
# Subject organisations that tools fill in when nobody edits the defaults
# (OpenSSL's "Internet Widgits Pty Ltd", Red Hat's "Default Company Ltd").
# Comma-separated, compared case-insensitively.
TLS_CERT_DEFAULT_ORGS = tuple(
    o.strip().lower() for o in os.environ.get(
        "TLS_CERT_DEFAULT_ORGS", "Internet Widgits Pty Ltd,Default Company Ltd").split(",")
    if o.strip())

# --- RADIUS / EAP / 802.1X (detectors/radius_problems.py, detectors/eap_problems.py) ---
# Request copies (first send + retransmissions) towards one server left without
# an answer before "no response" is reported: one lost datagram is not a fault.
RADIUS_NO_RESPONSE_MIN = _int_env("RADIUS_NO_RESPONSE_MIN", 2)
# An answer slower than this, or one that needed a retransmission, is "slow":
# NAS timeouts are usually 3-5 s, so a server near 1 s is close to failing over.
RADIUS_SLOW_THRESHOLD_S = float(os.environ.get("RADIUS_SLOW_THRESHOLD_S", 1.0))
# Access-Reject is "critical" when it is this share of at least this many final
# answers (Accept + Reject) from one server: the service is failing, not one user.
RADIUS_REJECT_CRIT_PCT = float(os.environ.get("RADIUS_REJECT_CRIT_PCT", 50.0))
RADIUS_REJECT_CRIT_MIN = _int_env("RADIUS_REJECT_CRIT_MIN", 5)
# EAP-Request/Identity sent to one MAC without any answer: a device with no
# 802.1X supplicant (printer, camera) that will fall back to MAB.
EAPOL_SILENT_MIN_REQUESTS = _int_env("EAPOL_SILENT_MIN_REQUESTS", 3)
# EAPOL-Start from one MAC that the switch never answers.
EAPOL_START_MIN = _int_env("EAPOL_START_MIN", 2)
# Windows logons (Kerberos, SMB2, LDAP). Wrong password or unknown user is
# reported from this many answers per server (one typo is normal); locked,
# disabled or expired accounts and configuration errors from the first one.
WINAUTH_FAILURE_MIN = _int_env("WINAUTH_FAILURE_MIN", 3)
# "critical" when this many distinct Kerberos users fail against one server:
# password spraying, or a service that broke for everyone.
WINAUTH_CRIT_USERS = _int_env("WINAUTH_CRIT_USERS", 10)
# Unknown SPN (Kerberos 7) is common noise; reported as info from this many.
WINAUTH_SPN_MIN = _int_env("WINAUTH_SPN_MIN", 3)

# --- Packet queries over the kept capture (POST /sessions/{id}/packets) ---
PACKET_QUERY_MAX_ROWS = _int_env("PACKET_QUERY_MAX_ROWS", 1000)
PACKET_QUERY_WORKERS = _int_env("PACKET_QUERY_WORKERS", 2)  # concurrent tshark runs
PACKET_QUERY_TIMEOUT_S = _int_env("PACKET_QUERY_TIMEOUT_S", 60)
# Zoom of the traffic chart (analysis/traffic_zoom.py)
TRAFFIC_ZOOM_BUCKETS = _int_env("TRAFFIC_ZOOM_BUCKETS", 240)
TRAFFIC_ZOOM_MAX_PACKETS = _int_env("TRAFFIC_ZOOM_MAX_PACKETS", 500000)
TRAFFIC_ZOOM_MIN_S = float(os.environ.get("TRAFFIC_ZOOM_MIN_S", 0.001))  # narrowest window
# TCP graph of one conversation (analysis/stream_graph.py)
TCPGRAPH_MAX_PACKETS = _int_env("TCPGRAPH_MAX_PACKETS", 200000)
TCPGRAPH_BUCKETS = _int_env("TCPGRAPH_BUCKETS", 200)
TCPGRAPH_MIN_DATA_PACKETS = _int_env("TCPGRAPH_MIN_DATA_PACKETS", 20)  # fewer: no verdict
TCPGRAPH_WINDOW_FULL_RATIO = float(os.environ.get("TCPGRAPH_WINDOW_FULL_RATIO", 0.9))  # in flight >= 90% of window
TCPGRAPH_WINDOW_LIMITED_SHARE = float(os.environ.get("TCPGRAPH_WINDOW_LIMITED_SHARE", 0.3))  # of time buckets with data
TCPGRAPH_LOSS_PCT = float(os.environ.get("TCPGRAPH_LOSS_PCT", 2.0))  # retransmitted data segments
# Frame numbers of duplicated frames remembered so later queries can mark them.
MAX_DUPLICATE_FRAMES_TRACKED = _int_env("MAX_DUPLICATE_FRAMES_TRACKED", 500000)

# --- Capture quality (limits of the capture itself, see analysis/quality.py) ---
# A frame identical to one seen within this window is a capture duplicate (port
# mirror copying ingress and egress, capture on several interfaces). A real
# retransmission arrives after an RTO or a few RTTs, far outside it.
DUP_FRAME_WINDOW_S = float(os.environ.get("DUP_FRAME_WINDOW_S", 0.001))
DUP_FRAME_TRACK = _int_env("DUP_FRAME_TRACK", 256)  # recent frames remembered
QUALITY_DUP_WARN_PCT = float(os.environ.get("QUALITY_DUP_WARN_PCT", 1.0))
QUALITY_MIN_CONV_PACKETS = _int_env("QUALITY_MIN_CONV_PACKETS", 4)
QUALITY_ONE_WAY_MIN_CONVS = _int_env("QUALITY_ONE_WAY_MIN_CONVS", 3)
QUALITY_ONE_WAY_INFO_PCT = float(os.environ.get("QUALITY_ONE_WAY_INFO_PCT", 10.0))
QUALITY_ONE_WAY_WARN_PCT = float(os.environ.get("QUALITY_ONE_WAY_WARN_PCT", 50.0))
QUALITY_MIDSTREAM_INFO_PCT = float(os.environ.get("QUALITY_MIDSTREAM_INFO_PCT", 50.0))
# "ACKed unseen segment" events (the capture point dropped packets): warning from here.
QUALITY_CAPTURE_DROPS_WARN = _int_env("QUALITY_CAPTURE_DROPS_WARN", 10)

# Local MCP server (app/mcp_server.py): captures kept analysed in memory at
# once; the least recently used one is forgotten beyond this.
MCP_MAX_CAPTURES = _int_env("MCP_MAX_CAPTURES", 8)

# --- VoIP: SIP and RTP (analysis/voip.py, detectors/sip_problems.py,
# detectors/rtp_one_way.py, detectors/rtp_quality.py). Provisional: to be
# reviewed with real PBX captures. ---
VOIP_MAX_CALLS = _int_env("VOIP_MAX_CALLS", 20000)  # SIP dialogs tracked
VOIP_MAX_STREAMS = _int_env("VOIP_MAX_STREAMS", 2000)  # RTP streams read from tshark
# An INVITE with no answer at all: resent, or this long before the capture ends.
SIP_NO_RESPONSE_S = float(os.environ.get("SIP_NO_RESPONSE_S", 4.0))
# Failed calls turn critical when at least this many and this share of calls fail.
SIP_FAIL_CRIT_MIN = _int_env("SIP_FAIL_CRIT_MIN", 5)
SIP_FAIL_CRIT_PCT = float(os.environ.get("SIP_FAIL_CRIT_PCT", 50.0))
# RTP streams shorter than this (about 1 s at 20 ms) are left alone.
RTP_MIN_PACKETS = _int_env("RTP_MIN_PACKETS", 50)
RTP_LOSS_WARN_PCT = float(os.environ.get("RTP_LOSS_WARN_PCT", 1.0))
RTP_LOSS_CRIT_PCT = float(os.environ.get("RTP_LOSS_CRIT_PCT", 5.0))
RTP_JITTER_WARN_MS = float(os.environ.get("RTP_JITTER_WARN_MS", 30.0))  # mean jitter

# --- Wi-Fi 802.11, monitor-mode captures (analysis/wifi.py, detectors/wifi_*.py).
# Provisional: set from common guidance and synthetic captures; recalibrate
# with a real monitor-mode capture. ---
WIFI_MIN_DATA_FRAMES = _int_env("WIFI_MIN_DATA_FRAMES", 100)  # per transmitter
WIFI_RETRY_WARN_PCT = float(os.environ.get("WIFI_RETRY_WARN_PCT", 10.0))
WIFI_RETRY_CRIT_PCT = float(os.environ.get("WIFI_RETRY_CRIT_PCT", 25.0))
WIFI_SIGNAL_WARN_DBM = float(os.environ.get("WIFI_SIGNAL_WARN_DBM", -70.0))  # average below this
WIFI_SIGNAL_CRIT_DBM = float(os.environ.get("WIFI_SIGNAL_CRIT_DBM", -80.0))
WIFI_DISCONNECT_WARN = _int_env("WIFI_DISCONNECT_WARN", 5)  # abnormal deauth/disassoc
WIFI_DEAUTH_FLOOD_PER_S = _int_env("WIFI_DEAUTH_FLOOD_PER_S", 20)  # from one sender in one second
# 4-way handshakes broken after message 2 (the AP rejects the client's MIC),
# per access point and client, before a finding (detectors/wifi_handshake.py).
WIFI_HANDSHAKE_FAIL_MIN = _int_env("WIFI_HANDSHAKE_FAIL_MIN", 2)
# Roaming: from the reassociation request (or the 802.11r authentication just
# before it) until the client can send data again (detectors/wifi_roaming.py).
WIFI_ROAM_SLOW_MS = float(os.environ.get("WIFI_ROAM_SLOW_MS", 150.0))
WIFI_ROAM_CRIT_MS = float(os.environ.get("WIFI_ROAM_CRIT_MS", 1000.0))
WIFI_ROAM_TIMEOUT_S = float(os.environ.get("WIFI_ROAM_TIMEOUT_S", 5.0))  # unfinished after this
# Airtime (detectors/wifi_airtime.py): median data rate per transmitter below
# this, and channel utilisation announced by access points in their beacons
# (QBSS Load element), averaged per access point.
WIFI_LOW_RATE_MBPS = float(os.environ.get("WIFI_LOW_RATE_MBPS", 12.0))
WIFI_CHANNEL_BUSY_WARN_PCT = float(os.environ.get("WIFI_CHANNEL_BUSY_WARN_PCT", 50.0))
WIFI_CHANNEL_BUSY_CRIT_PCT = float(os.environ.get("WIFI_CHANNEL_BUSY_CRIT_PCT", 80.0))
WIFI_MIN_BEACONS = _int_env("WIFI_MIN_BEACONS", 10)  # with QBSS Load, per access point

# --- Two capture points (POST /compare-points) ---
# Packets read from each capture (TCP and UDP only).
TWO_POINTS_MAX_PACKETS = _int_env("TWO_POINTS_MAX_PACKETS", 500_000)
# Largest one-way delay accepted between the two points once the clock offset is known.
TWO_POINTS_MAX_DELAY_S = float(os.environ.get("TWO_POINTS_MAX_DELAY_S", 2.0))
# Seconds trimmed at each end of the shared time window (captures start and stop at different moments).
TWO_POINTS_MARGIN_S = float(os.environ.get("TWO_POINTS_MARGIN_S", 1.0))
# Conversations listed in each table of the result.
TWO_POINTS_MAX_FLOWS = _int_env("TWO_POINTS_MAX_FLOWS", 50)

# --- Services seen from the capture (analysis/services.py, detectors/quic_blocked.py,
# asymmetric_route.py, proxy_problems.py, captive_portal.py, ntp_problems.py,
# ipv6_fallback.py, saas_problems.py). Provisional: set from synthetic captures. ---
MAX_NTP_PAIRS = _int_env("MAX_NTP_PAIRS", 200)
MAX_HTTP_REDIRECTS = _int_env("MAX_HTTP_REDIRECTS", 2000)
# QUIC (UDP 443): datagrams sent with no answer before it counts as blocked.
QUIC_MIN_UNANSWERED = _int_env("QUIC_MIN_UNANSWERED", 3)
# TCP to the same server within this many seconds after the unanswered QUIC = fallback.
QUIC_FALLBACK_WINDOW_S = float(os.environ.get("QUIC_FALLBACK_WINDOW_S", 30.0))
# Asymmetric routing: conversations seen in one direction only, per remote host.
ASYM_MIN_CONVS = _int_env("ASYM_MIN_CONVS", 2)
# NTP: requests with no reply, and clock offset that breaks Kerberos (5 min) or TLS.
NTP_MIN_UNANSWERED = _int_env("NTP_MIN_UNANSWERED", 2)
NTP_OFFSET_WARN_S = float(os.environ.get("NTP_OFFSET_WARN_S", 1.0))
NTP_OFFSET_CRIT_S = float(os.environ.get("NTP_OFFSET_CRIT_S", 300.0))
# IPv6 that fails before IPv4 is tried: delay (seconds) before it is a warning.
IPV6_FALLBACK_WARN_S = float(os.environ.get("IPV6_FALLBACK_WARN_S", 1.0))
# Captive portal: distinct hosts redirected to the same place.
CAPTIVE_MIN_HOSTS = _int_env("CAPTIVE_MIN_HOSTS", 2)
# Teams / Zoom media over UDP: datagrams with no answer before it counts as blocked.
SAAS_MEDIA_MIN_UNANSWERED = _int_env("SAAS_MEDIA_MIN_UNANSWERED", 3)

# --- Requests nobody answers and refusals (analysis/requests.py, detectors/ping_problems.py,
# snmp_unanswered.py, dhcpv6_problems.py, bgp_sessions.py, smtp_rejected.py, sql_errors.py).
# Provisional: set from synthetic captures. ---
MAX_REQUEST_PAIRS = _int_env("MAX_REQUEST_PAIRS", 2000)  # per protocol
MAX_PINGS_PER_PAIR = _int_env("MAX_PINGS_PER_PAIR", 20000)
# An echo sent less than this before the capture ends may still get its reply.
PING_REPLY_WAIT_S = float(os.environ.get("PING_REPLY_WAIT_S", 2.0))
PING_MIN_UNANSWERED = _int_env("PING_MIN_UNANSWERED", 3)
PING_LOSS_MIN = _int_env("PING_LOSS_MIN", 3)  # lost pings
PING_LOSS_WARN_PCT = float(os.environ.get("PING_LOSS_WARN_PCT", 2.0))
PING_LOSS_CRIT_PCT = float(os.environ.get("PING_LOSS_CRIT_PCT", 20.0))
SNMP_MIN_UNANSWERED = _int_env("SNMP_MIN_UNANSWERED", 3)
DHCPV6_MIN_ATTEMPTS = _int_env("DHCPV6_MIN_ATTEMPTS", 3)  # same transaction, sent again
BGP_FLAP_MIN_SESSIONS = _int_env("BGP_FLAP_MIN_SESSIONS", 3)  # OPEN in this many connections
SMTP_REJECT_WARN = _int_env("SMTP_REJECT_WARN", 3)
SQL_LOGIN_MIN = _int_env("SQL_LOGIN_MIN", 1)
SQL_OTHER_ERRORS_MIN = _int_env("SQL_OTHER_ERRORS_MIN", 5)

# --- Broadcast storms and microbursts (analysis/bursts.py). Provisional. ---
BROADCAST_STORM_PPS = _int_env("BROADCAST_STORM_PPS", 500)
BROADCAST_STORM_MIN_SECONDS = _int_env("BROADCAST_STORM_MIN_SECONDS", 2)
# Share of repeated frames that points at a layer-2 loop instead of a chatty host.
BROADCAST_LOOP_SHARE = float(os.environ.get("BROADCAST_LOOP_SHARE", 0.5))
MAX_BROADCAST_FRAMES = _int_env("MAX_BROADCAST_FRAMES", 20000)  # distinct frames remembered
MAX_LOAD_SLICES = _int_env("MAX_LOAD_SLICES", 300_000)  # 100 ms each, only those with traffic
# A 10 ms peak counts as a burst at this rate and this many times the capture's average.
BURST_MIN_MBPS = float(os.environ.get("BURST_MIN_MBPS", 100.0))
BURST_MIN_RATIO = float(os.environ.get("BURST_MIN_RATIO", 10.0))
BURST_AFTER_SLICES = _int_env("BURST_AFTER_SLICES", 3)  # losses show up to 300 ms later
BURST_MIN_LOSSES = _int_env("BURST_MIN_LOSSES", 5)  # slices with loss next to a burst
BURST_MIN_CALM_SLICES = _int_env("BURST_MIN_CALM_SLICES", 30)  # to compare with
BURST_LOSS_RATIO = float(os.environ.get("BURST_LOSS_RATIO", 5.0))

# How the conversations behind the findings went (analysis/digest.py), for the AI.
MAX_DIGESTS = _int_env("MAX_DIGESTS", 12)
DIGEST_PER_ISSUE = _int_env("DIGEST_PER_ISSUE", 3)  # conversations told about per finding
DIGEST_SILENCE_MIN_S = float(os.environ.get("DIGEST_SILENCE_MIN_S", 0.2))  # shorter ones say nothing
