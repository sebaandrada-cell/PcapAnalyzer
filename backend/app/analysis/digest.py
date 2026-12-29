"""How each conversation behind a finding went, in one row.

The AI gets counters per conversation (how many retransmissions, how big) but
not the story: which side lost packets, where the longest silence is, who
closed and when. To learn it the agent had to ask for each conversation, and
the diagnosis, which has no tools, never knew. Only TCP headers, times and
frame numbers are used; nothing here comes from the payload.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from .. import config
from ..models import ConversationDigest, Issue
from .turns import _client_is_src

_SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}


@dataclass
class FlowState:
    """Per TCP conversation. ``fwd`` is the sender of its first segment."""

    first_frame: int = 0
    last_frame: int = 0
    last_ts: Optional[float] = None
    resent_fwd: int = 0
    resent_rev: int = 0
    first_resent_frame: int = 0
    silence_s: float = 0.0
    silence_from: int = 0  # last frame before it
    silence_to: int = 0    # the frame that ended it
    silence_ended_fwd: bool = False
    last_data_ts: Optional[float] = None
    close: str = ""  # fin | rst, whichever came first
    close_fwd: bool = False
    close_frame: int = 0
    close_after_data_s: Optional[float] = None


def track(flow: FlowState, ts: float, frame: int, forward: bool, length: int, *,
          fin: bool, reset: bool, resent: bool) -> None:
    """One TCP segment, copies left out, in capture order."""
    if not flow.first_frame:
        flow.first_frame = frame
    if flow.last_ts is not None and not flow.close and ts - flow.last_ts > flow.silence_s:
        flow.silence_s, flow.silence_ended_fwd = ts - flow.last_ts, forward
        flow.silence_from, flow.silence_to = flow.last_frame, frame
    if resent:
        if forward:
            flow.resent_fwd += 1
        else:
            flow.resent_rev += 1
        flow.first_resent_frame = flow.first_resent_frame or frame
    if (fin or reset) and not flow.close:
        flow.close, flow.close_fwd, flow.close_frame = ("rst" if reset else "fin"), forward, frame
        if flow.last_data_ts is not None:
            flow.close_after_data_s = max(0.0, ts - flow.last_data_ts)
    if length:
        flow.last_data_ts = ts
    flow.last_frame = frame
    flow.last_ts = ts if flow.last_ts is None else max(ts, flow.last_ts)


def _streams(issue: Issue) -> List[int]:
    evidence = issue.evidence
    found = [evidence.get("stream_id")]
    listed = evidence.get("stream_ids")
    found += listed if isinstance(listed, list) else []
    return [s for s in found if isinstance(s, int)]


def _chosen(issues: Iterable[Issue]) -> Dict[int, List[str]]:
    """Conversations to tell about -> ids of their findings, worst findings first.

    A finding seen in fifty conversations gives a few examples, so that it does
    not take the place of the others.
    """
    chosen: Dict[int, List[str]] = {}
    ranked = sorted(issues, key=lambda i: _SEVERITY_RANK[i.severity])
    for issue in ranked:
        for stream in _streams(issue)[:config.DIGEST_PER_ISSUE]:
            if stream not in chosen and len(chosen) >= config.MAX_DIGESTS:
                continue
            ids = chosen.setdefault(stream, [])
            if issue.id not in ids:
                ids.append(issue.id)
    return chosen


def _handshake(conv) -> str:
    if conv.syn_ts is None:
        return "not_captured"
    if conv.synack_seen:
        return "completed"
    return "refused" if conv.rst_ts is not None else "no_answer"


def build(issues: List[Issue], convs: Dict[int, object], turns, first_ts: float) -> List[ConversationDigest]:
    chosen = _chosen(issues)
    answers: Dict[int, List[tuple]] = {}
    for service in turns.services.values():
        for _, wait, stream, frame in service.samples:
            if stream in chosen:
                answers.setdefault(stream, []).append((wait, frame))
    rows = []
    for stream, ids in chosen.items():
        conv = convs.get(stream)
        if conv is None:
            continue
        flow = conv.flow
        by_client = _client_is_src(conv)  # True: "fwd" is the client

        def who(forward: bool) -> str:
            return "client" if forward == by_client else "server"

        ends = ["%s:%d" % (conv.src, conv.src_port), "%s:%d" % (conv.dst, conv.dst_port)]
        client, server = ends if by_client else reversed(ends)
        up, down = (conv.bytes_fwd, conv.bytes_rev) if by_client else (conv.bytes_rev, conv.bytes_fwd)
        up_lost, down_lost = ((flow.resent_fwd, flow.resent_rev) if by_client
                              else (flow.resent_rev, flow.resent_fwd))
        waits = answers.get(stream, [])
        slowest = max(waits, default=None)
        silent = flow.silence_s >= config.DIGEST_SILENCE_MIN_S
        rows.append(ConversationDigest(
            stream_id=stream, issue_ids=ids, client=client, server=server,
            first_frame=flow.first_frame, last_frame=flow.last_frame,
            start_s=round(max(0.0, conv.first_ts - first_ts), 3),
            duration_s=round(max(0.0, conv.last_ts - conv.first_ts), 3),
            handshake=_handshake(conv),
            bytes_from_client=up, bytes_from_server=down,
            resent_by_client=up_lost, resent_by_server=down_lost,
            first_resent_frame=flow.first_resent_frame or None,
            answers=len(waits),
            slowest_answer_ms=round(slowest[0] * 1000, 1) if slowest else None,
            slowest_answer_frame=slowest[1] if slowest else None,
            silence_s=round(flow.silence_s, 3) if silent else None,
            silence_frames=[flow.silence_from, flow.silence_to] if silent else [],
            silence_ended_by=who(flow.silence_ended_fwd) if silent else None,
            closed=flow.close or "open",
            closed_by=who(flow.close_fwd) if flow.close else None,
            close_frame=flow.close_frame or None,
            close_after_data_s=(round(flow.close_after_data_s, 3)
                                if flow.close_after_data_s is not None else None),
        ))
    return rows
