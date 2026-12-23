"""VoIP: SIP call setup and RTP audio quality.

What a technician with a PBX or a SIP trunk is asked about: calls that do not
connect, the provider or PBX that does not answer, phones that fail to
register, one-way audio and choppy audio.

* SIP comes from the single pass: request methods, status codes and the CSeq
  method, grouped per dialog. The Call-ID is reduced on arrival to the
  per-analysis keyed hash of analysis/auth.py and never reaches the result;
  From/To/Contact (phone numbers, user names) are not read at all.
* RTP comes from a second tshark pass, ``-z rtp,streams``, run only when the
  first pass saw RTP: per stream, packets, loss and jitter exactly as
  Wireshark's RTP Streams window computes them. tshark only recognises RTP
  when it saw the SIP/SDP that set the call up (SIP over TLS hides it), so a
  capture started mid-call or with encrypted signalling shows no RTP.
"""
from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .. import config
from ..decode_as import decode_as_args
from ..tshark import field as fget, is_cut_short

_log = logging.getLogger("pcapanalyzer.analysis")


@dataclass
class SipCall:
    caller: str  # IP that sent the first INVITE
    server: str  # IP it was sent to (PBX, proxy, provider)
    first_invite_ts: float
    invites: int = 0  # INVITE requests, resends included
    responses: int = 0  # any response to an INVITE of this dialog
    final_codes: List[int] = field(default_factory=list)  # final responses (>= 200) in order


@dataclass
class VoipState:
    calls: Dict[str, SipCall] = field(default_factory=dict)  # hashed Call-ID -> dialog
    # (registrar IP, status code) -> failed REGISTER answers
    register_failures: Dict[Tuple[str, int], int] = field(default_factory=dict)
    register_clients: Dict[Tuple[str, int], Set[str]] = field(default_factory=dict)
    sip_messages: int = 0
    rtp_packets: int = 0
    last_ts: Optional[float] = None
    truncated: bool = False


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def track(
    state: VoipState, layers: dict, chain: List[str], src: Optional[str], dst: Optional[str],
    ts: float, pseudonym: Callable[[Optional[str]], Optional[str]],
) -> None:
    if "rtp" in chain:
        state.rtp_packets += 1
    if "sip" not in chain or not src or not dst:
        return
    state.sip_messages += 1
    state.last_ts = ts
    method = fget(layers, "sip.Method")
    code = _int(fget(layers, "sip.Status-Code"))
    cseq_method = fget(layers, "sip.CSeq.method")
    call_id = pseudonym(fget(layers, "sip.Call-ID"))
    if method == "INVITE" and call_id:
        call = state.calls.get(call_id)
        if call is None:
            if len(state.calls) >= config.VOIP_MAX_CALLS:
                state.truncated = True
                return
            call = state.calls[call_id] = SipCall(caller=src, server=dst, first_invite_ts=ts)
        call.invites += 1
    elif code is not None and cseq_method == "INVITE" and call_id:
        call = state.calls.get(call_id)
        if call is not None:
            call.responses += 1
            if code >= 200:
                call.final_codes.append(code)
    elif code is not None and cseq_method == "REGISTER" and code >= 300 and code not in (401, 407):
        # 401/407 are the normal digest challenge before the real REGISTER.
        key = (src, code)
        if key in state.register_failures or len(state.register_failures) < config.VOIP_MAX_CALLS:
            state.register_failures[key] = state.register_failures.get(key, 0) + 1
            clients = state.register_clients.setdefault(key, set())
            if len(clients) < 50:
                clients.add(dst)


@dataclass
class RtpStream:
    src: str
    src_port: int
    dst: str
    dst_port: int
    ssrc: str
    payload: str
    packets: int
    lost: int
    lost_pct: float
    max_delta_ms: float
    mean_jitter_ms: float
    max_jitter_ms: float
    start_s: float  # seconds since the first packet of the capture
    end_s: float


# One line of `tshark -q -z rtp,streams` (same layout in 4.x and 5.0):
#   start end src sport dst dport 0xSSRC payload pkts lost (pct%) min/mean/max delta,
#   min/mean/max jitter, and "X" when Wireshark flags a problem.
_STREAM_LINE = re.compile(
    r"^\s*(?P<start>[\d.]+)\s+(?P<end>[\d.]+)\s+(?P<src>\S+)\s+(?P<sport>\d+)\s+"
    r"(?P<dst>\S+)\s+(?P<dport>\d+)\s+(?P<ssrc>0x[0-9A-Fa-f]+)\s+(?P<payload>\S.*?)\s+"
    r"(?P<pkts>\d+)\s+(?P<lost>-?\d+)\s+\((?P<pct>-?[\d.]+)%\)\s+"
    r"(?P<dmin>[\d.]+)\s+(?P<dmean>[\d.]+)\s+(?P<dmax>[\d.]+)\s+"
    r"(?P<jmin>[\d.]+)\s+(?P<jmean>[\d.]+)\s+(?P<jmax>[\d.]+)(?:\s+X)?\s*$"
)


def parse_rtp_streams(text: str) -> Tuple[List[RtpStream], bool]:
    """Streams from the ``rtp,streams`` tap text; True when the list was cut."""
    streams: List[RtpStream] = []
    for line in text.splitlines():
        match = _STREAM_LINE.match(line)
        if match is None:
            continue
        if len(streams) >= config.VOIP_MAX_STREAMS:
            return streams, True
        g = match.groupdict()
        streams.append(RtpStream(
            src=g["src"], src_port=int(g["sport"]), dst=g["dst"], dst_port=int(g["dport"]),
            ssrc=g["ssrc"].lower(), payload=g["payload"][:32], packets=int(g["pkts"]),
            lost=int(g["lost"]), lost_pct=float(g["pct"]), max_delta_ms=float(g["dmax"]),
            mean_jitter_ms=float(g["jmean"]), max_jitter_ms=float(g["jmax"]),
            start_s=float(g["start"]), end_s=float(g["end"]),
        ))
    return streams, False


def collect_rtp_streams(
    tshark_path: str, pcap_path: str, timeout_s: int, decode_as: Optional[List[str]] = None,
) -> Tuple[List[RtpStream], bool]:
    """Second pass with Wireshark's RTP stream analysis.

    Returns (streams, complete). A failure costs these findings only.
    """
    cmd = [tshark_path, "-n", "-r", pcap_path, *decode_as_args(decode_as or []),
           "-q", "-z", "rtp,streams"]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired:
        _log.warning("El análisis de flujos RTP superó el tiempo máximo.")
        return [], False
    except OSError:
        _log.warning("No se pudo ejecutar tshark para los flujos RTP.")
        return [], False
    if proc.returncode != 0 and not is_cut_short(proc.stderr.decode("utf-8", "replace")):
        _log.warning("tshark falló al analizar los flujos RTP (código %d).", proc.returncode)
        return [], False
    streams, cut = parse_rtp_streams(proc.stdout.decode("utf-8", "replace"))
    return streams, not cut
