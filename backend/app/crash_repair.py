"""Captures that make tshark itself crash.

A bug in one of tshark's dissectors kills the whole process when it reaches a
packet it cannot handle, and with it the analysis of every other packet. This
module finds that packet and writes a copy of the capture where only its first
byte is left, so there is nothing to dissect in it. The packet keeps its place
and its time: frame numbers stay the ones of the user's file.
"""
from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import List, Optional, Sequence

from . import config
from .tls_keylog import find_editcap
from .tshark import FIELDS, TsharkCrashError, TsharkTimeoutError, decode_as_args, is_cut_short

_log = logging.getLogger("uvicorn.error")

# Signals a process raises on itself. SIGKILL is not here: it is the system
# running out of memory, and trying again would only do it once more.
_CRASH_SIGNALS = {
    getattr(signal, name) for name in
    ("SIGSEGV", "SIGABRT", "SIGFPE", "SIGBUS", "SIGILL", "SIGTRAP") if hasattr(signal, name)
}


@dataclass
class RepairedCapture:
    path: str  # a temporary file; the caller deletes it
    blanked_frames: List[int]
    cut_short: bool  # the original ends in the middle of a packet


def is_repairable(error: TsharkCrashError) -> bool:
    return error.signal in _CRASH_SIGNALS


def _packets_before_crash(tshark_path: str, pcap_path: str, decode_as: Optional[Sequence[str]],
                          timeout_s: float, fields: Sequence[str] = FIELDS) -> Optional[int]:
    """Packets dissected before tshark crashed, or None if it did not crash.

    ``-l`` flushes after each packet; without it the last ones die in tshark's
    output buffer. Every packet is two lines of ek output (index and layers).
    """
    cmd = [tshark_path, "-r", pcap_path, "-n", "-l", "-T", "ek"] + decode_as_args(decode_as)
    for name in fields:
        cmd += ["-e", name]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        proc.kill()

    timer = threading.Timer(max(0.1, timeout_s), expire)
    timer.start()
    lines = 0
    try:
        assert proc.stdout is not None
        while chunk := proc.stdout.read1(65536):  # type: ignore[attr-defined]
            lines += chunk.count(b"\n")
        returncode = proc.wait()
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if proc.stdout is not None:
            proc.stdout.close()
    if expired.is_set():
        raise TsharkTimeoutError("crash repair")
    return lines // 2 if -returncode in _CRASH_SIGNALS else None


def _run(cmd: List[str], timeout_s: float) -> bool:
    """Run editcap or mergecap. True when it warned that the file is cut short."""
    done = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          timeout=max(0.1, timeout_s))
    cut = is_cut_short(done.stderr.decode("utf-8", "replace"))
    if done.returncode != 0 and not cut:
        raise OSError("%s exited with code %d" % (os.path.basename(cmd[0]), done.returncode))
    return cut


def _blank_frame(editcap: str, mergecap: str, source: str, target: str, frame: int,
                 folder: str, deadline: float) -> bool:
    """Copy ``source`` leaving one byte of ``frame``. True if it is cut short."""
    pieces = [("%d" % frame, ["-s", "1"]), ("%d-0" % (frame + 1), [])]
    if frame > 1:
        pieces.insert(0, ("1-%d" % (frame - 1), []))
    paths: List[str] = []
    cut = False
    for index, (selection, options) in enumerate(pieces):
        path = os.path.join(folder, "piece%d" % index)
        cut = _run([editcap] + options + ["-r", source, path, selection],
                   deadline - time.monotonic()) or cut
        paths.append(path)
    _run([mergecap, "-a", "-w", target] + paths, deadline - time.monotonic())
    for path in paths:
        os.unlink(path)
    return cut


def extract_frame(tshark_path: str, pcap_path: str, frame: int, timeout_s: float) -> Optional[str]:
    """A temporary capture with only ``frame``, whole; the caller deletes it."""
    editcap = find_editcap(tshark_path)
    if editcap is None:
        return None
    fd, path = tempfile.mkstemp(suffix=".pcapng")
    os.close(fd)
    try:
        _run([editcap, "-r", pcap_path, path, "%d" % frame], timeout_s)
        return path
    except (OSError, subprocess.SubprocessError):
        os.unlink(path)
        return None


def repair(tshark_path: str, pcap_path: str, decode_as: Optional[Sequence[str]] = None,
           fields: Sequence[str] = FIELDS) -> Optional[RepairedCapture]:
    """A copy of the capture tshark can read, or None when there is no way.

    ``fields`` are the ones the failed pass asked for: which dissectors run in
    full, and so which packets crash, can depend on them.
    Gives up after TSHARK_MAX_CRASH_PACKETS packets or TSHARK_TIMEOUT_S seconds.
    """
    editcap = find_editcap(tshark_path)
    mergecap = find_editcap(tshark_path, "mergecap")
    if editcap is None or mergecap is None:
        return None
    deadline = time.monotonic() + config.TSHARK_TIMEOUT_S
    folder = tempfile.mkdtemp(prefix="repair-")
    try:
        current = pcap_path
        blanked: List[int] = []
        cut = False
        while True:
            before = _packets_before_crash(tshark_path, current, decode_as,
                                           deadline - time.monotonic(), fields)
            if before is None:
                break
            frame = before + 1
            if len(blanked) >= config.TSHARK_MAX_CRASH_PACKETS or frame in blanked:
                return None
            target = os.path.join(folder, "repaired%d.pcapng" % len(blanked))
            cut = _blank_frame(editcap, mergecap, current, target, frame, folder, deadline) or cut
            if current != pcap_path:
                os.unlink(current)
            blanked.append(frame)
            current = target
        if not blanked:
            return None
        fd, path = tempfile.mkstemp(suffix=".pcapng")
        os.close(fd)
        os.chmod(current, 0o600)
        os.replace(current, path)
        _log.warning("tshark se cerraba con %d paquete(s) de una captura; se analiza el resto.",
                     len(blanked))
        return RepairedCapture(path=path, blanked_frames=sorted(blanked), cut_short=cut)
    except (OSError, subprocess.SubprocessError, TsharkTimeoutError):
        return None
    finally:
        shutil.rmtree(folder, ignore_errors=True)
