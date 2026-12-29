"""Check what the AI cited: every packet and filter is run against the capture.

It proves that the evidence exists, not that the reading of it is right, and
the wording shown to the user says so. The confidence is computed from the
checks and the quality of the capture; the model has no say in it. Nothing
here is sent back to the model.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import config
from ..analysis.proof import count_frames
from ..decode_as import decode_as_args
from ..models import AnalysisResult
from ..sessions import Session
from .fields import check_filter
from .prompts import NO_FAULT, REPORT_HEADERS
from .tools import ToolContext, filter_error
from .tshark_run import ToolError, ToolTimeout, run_tshark_bounded

logger = logging.getLogger("pcapanalyzer.agent")

# Same marks as frontend/src/evidence.ts.
_MARK = re.compile(
    r"\[\[(?:pkt:\s*(?P<a>\d+)(?:\s*[-–]\s*(?P<b>\d+))?|(?P<kind>filter|none):\s*(?P<filter>[^\]]+?))\s*\]\]")
_HEADING = re.compile(r"^#{1,2}\s+(.*?)\s*$")
_SUBHEADING = re.compile(r"^#{3,6}\s+")
_ITEM = re.compile(r"^(?:[-*•]|\d+[.)])\s+")
_ALL_FRAMES = "frame"
_MAX_LISTING_BYTES = 8 * 1024 * 1024

OK, FAILED, UNCHECKED = "ok", "failed", "unchecked"


def parse_marks(text: str) -> List[Tuple[str, str]]:
    """(kind, value) of every mark, without repeats, in order of appearance."""
    found: Dict[Tuple[str, str], None] = {}
    for m in _MARK.finditer(text):
        if m["a"]:
            low, high = sorted((int(m["a"]), int(m["b"] or m["a"])))
            found[("pkt", "%d-%d" % (low, high))] = None
        elif m["filter"].strip():
            found[(m["kind"], m["filter"].strip())] = None
    return list(found)


def _section(text: str, header: str) -> Optional[str]:
    lines: Optional[List[str]] = None
    for line in text.splitlines():
        heading = _HEADING.match(line.strip())
        if heading:
            if lines is not None:
                break
            if heading.group(1).strip("* ").lower() == header.lower():
                lines = []
        elif lines is not None:
            lines.append(line)
    return None if lines is None else "\n".join(lines)


def split_findings(text: str, lang: str) -> List[str]:
    """The separate findings of a report: its ### blocks, or its top-level items."""
    body = _section(text, REPORT_HEADERS.get(lang, REPORT_HEADERS["es"])[1])
    if not body:
        return []
    lines = body.splitlines()
    starts = _SUBHEADING if any(_SUBHEADING.match(ln) for ln in lines) else _ITEM
    findings: List[List[str]] = []
    for line in lines:
        if starts.match(line):
            findings.append([line])
        elif findings:
            findings[-1].append(line)
    return ["\n".join(f) for f in findings]


def says_no_fault(text: str, lang: str) -> bool:
    verdict = _section(text, REPORT_HEADERS.get(lang, REPORT_HEADERS["es"])[0]) or ""
    return NO_FAULT.get(lang, NO_FAULT["es"]).rstrip(".").lower() in verdict.lower()


def _count_one(pcap_path: str, display_filter: str, decode_as: Any, timeout_s: float) -> Optional[int]:
    """Frames a filter shows, -1 if tshark refuses it, None if there was no time."""
    try:
        out, _ = run_tshark_bounded(
            ["-r", pcap_path, *decode_as_args(decode_as), "-Y", display_filter,
             "-T", "fields", "-e", "frame.number"],
            timeout_s=max(1, int(timeout_s)), max_bytes=_MAX_LISTING_BYTES)
    except ToolTimeout:
        return None
    except ToolError:
        return -1
    return out.count("\n")


def _count_all(session: Session, pcap_path: str, tshark_path: str,
               filters: Sequence[str]) -> Tuple[Dict[str, int], int]:
    """filter -> frames (-1: refused by tshark), and the number of the last frame."""
    deadline = time.monotonic() + config.AGENT_CHECK_TIMEOUT_S
    decode_as = session.analysis.decode_as
    # io,stat counts them all in one pass but splits on commas ("in {1, 2}").
    together = [f for f in filters if "," not in f]
    rows = count_frames(tshark_path, pcap_path, [_ALL_FRAMES] + together,
                        config.AGENT_CHECK_TIMEOUT_S, decode_as)
    counts = {f: rows[f][0] for f in together if f in rows}
    last = rows[_ALL_FRAMES][2] if _ALL_FRAMES in rows else 0
    if not last:
        last = session.analysis.summary.packets + session.analysis.meta.skipped_packets
    for display_filter in filters:
        left = deadline - time.monotonic()
        if display_filter in counts or left < 1:
            continue
        count = _count_one(pcap_path, display_filter, decode_as, left)
        if count is not None:
            counts[display_filter] = count
    return counts, last


def _confidence(statuses: Sequence[str], unbacked: int, unread: bool, limited: bool, no_fault: bool,
                analysis: AnalysisResult) -> Tuple[str, List[Dict[str, Any]]]:
    """high, medium or low, with every reason that lowered it."""
    failed, confirmed = statuses.count(FAILED), statuses.count(OK)
    critical = sum(issue.severity == "critical" for issue in analysis.issues)
    quality = analysis.capture_quality.verdict
    reasons: List[Dict[str, Any]] = []
    low = False

    def add(code: str, n: int = 0, serious: bool = False) -> None:
        nonlocal low
        reasons.append({"code": code, "n": n})
        low = low or serious

    if not confirmed:
        add("no_evidence", serious=True)
    if failed:
        add("failed", failed, serious=failed >= confirmed)
    if unbacked:
        add("unbacked", unbacked)
    if unread:
        add("unread")
    if statuses.count(UNCHECKED):
        add("unchecked", statuses.count(UNCHECKED))
    if no_fault and critical:
        add("against_detectors", critical, serious=True)
    if quality != "good":
        add("quality_" + quality, serious=quality == "poor")
    if limited:
        add("limited")
    return ("low" if low else "medium" if reasons else "high"), reasons


def verify_answer(session: Session, pcap_path: str, tshark_path: str, text: str, lang: str,
                  limited: bool = False, report: bool = False) -> Optional[Dict[str, Any]]:
    """What the interface shows under an answer, or None when there is nothing to check."""
    marks = parse_marks(text)
    if not marks and not report:
        return None
    checked = marks[:config.AGENT_CHECK_MAX_MARKS]
    cited = list(dict.fromkeys(value for kind, value in checked if kind != "pkt"))
    allowed = [f for f in cited if check_filter(f, session.content_allowed) is None]
    counts, last = _count_all(session, pcap_path, tshark_path, allowed)
    # A filter the content switch refuses never sees the packets, but one with
    # an invented field is wrong whatever the switch says.
    ctx = ToolContext(session=session, pcap_path=pcap_path, tshark_path=tshark_path)
    for display_filter in cited:
        if display_filter not in allowed:
            refusal = filter_error(ctx, display_filter)
            if refusal is not None and refusal.content["error"] == "invalid_filter":
                counts[display_filter] = -1

    results: List[Dict[str, Any]] = []
    status_of: Dict[Tuple[str, str], str] = {}
    for kind, value in marks:
        frames: Optional[int] = None
        if (kind, value) not in checked:
            status = UNCHECKED
        elif kind == "pkt":
            low, high = (int(n) for n in value.split("-"))
            status = OK if low >= 1 and high <= last else FAILED
        else:
            count = counts.get(value)
            if count is None:
                status = UNCHECKED
            elif count < 0:
                status = FAILED
            else:
                frames = count
                status = OK if (count == 0) == (kind == "none") else FAILED
        status_of[(kind, value)] = status
        results.append({"kind": kind, "value": value, "status": status, "frames": frames})

    findings = split_findings(text, lang) if report else []
    unbacked = sum(not any(status_of[m] == OK for m in parse_marks(f)) for f in findings)
    no_fault = report and says_no_fault(text, lang)
    level, reasons = _confidence([r["status"] for r in results], unbacked,
                                 report and not findings and not no_fault, limited, no_fault,
                                 session.analysis)
    return {
        "marks": results, "findings": len(findings), "unbacked": unbacked,
        "no_fault": no_fault, "confidence": level, "reasons": reasons,
    }
