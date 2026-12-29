"""Command line analysis, without the web interface.

For MSP scripts and RMM checks:

    python -m app.cli analyze captura.pcapng                 # short summary
    python -m app.cli analyze captura.pcapng --markdown      # text for a ticket
    python -m app.cli analyze captura.pcapng --json          # machine readable
    python -m app.cli anonymize captura.pcapng -o limpia.pcapng   # copy to share

The capture is read in place and nothing is uploaded. The exit code follows
the monitoring-plugin convention so an RMM can alert on it directly:
0 nothing to report, 1 the worst finding is a warning, 2 there is a critical
finding, 3 the capture could not be analysed.

Output privacy: the summary and the Markdown carry the findings, which name
hosts, ports and sometimes DNS or TLS names from the capture. ``--json`` adds
the summary figures; ``--json --full`` is the whole analysis the web app gets
(DNS queries, HTTP requests, packet list), so think twice before an RMM ships
it off the machine. Payloads are never part of any output.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zlib
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__, config
from .analysis import analyze_pcap
from .analysis.proof import frames_text
from .anonymize import AnonymizeError, CaptureFormatError, anonymize_capture
from .capture_files import CaptureFileError, ZSTD_MAGIC, decompress_zstd, file_sha256, looks_like_capture
from .decode_as import DecodeAsError, parse_rules as parse_decode_as
from .i18n import use_lang
from .spanish import decimal_comma
from .models import AnalysisResult, Issue
from .tshark import TsharkError, TsharkTimeoutError, find_tshark, install_instructions

EXIT_OK = 0
EXIT_WARNING = 1
EXIT_CRITICAL = 2
EXIT_ERROR = 3

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
_SEVERITY_LABEL = {
    "es": {"critical": "CRÍTICO", "warning": "AVISO", "info": "INFO"},
    "en": {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"},
}
_TEXT = {
    "es": {
        "title": "Análisis de {name}",
        "window": "Ventana",
        "packets": "{count} paquetes",
        "sha256": "SHA-256",
        "proof": "Filtro",
        "quality": "Calidad de la captura",
        "verdict": {"good": "buena", "fair": "con matices", "poor": "limitada"},
        "findings": "Avisos",
        "none": "No se ha detectado ningún problema.",
        "more": "Y {count} avisos más (usa --limit 0 para verlos todos).",
        "footer": "PcapAnalyzer {version}, tshark {tshark}. Revisar antes de enviar.",
        "too_big": "La captura supera el máximo de {mb} MB (MAX_UPLOAD_MB).",
        "not_found": "No existe el archivo: {path}",
        "not_capture": "El archivo no es un .pcap, .pcapng ni un .gz/.zst de uno.",
        "timeout": "El análisis ha tardado más del tiempo máximo.",
        "tshark": "tshark no ha podido leer la captura.",
        "exists": "Ya existe un archivo con ese nombre: {path}",
        "unreadable": "No se ha podido leer o escribir la captura.",
        "anonymized": "{packets} paquetes en {path}",
        "blanked": "{count} paquetes de un tipo no admitido van vacíos (solo hora y tamaño).",
        "review": "Reduce el riesgo, no lo elimina: siguen a la vista la hora, los tamaños, los puertos y qué "
                  "equipo habla con cuál. Revisa la copia antes de enviarla.",
    },
    "en": {
        "title": "Analysis of {name}",
        "window": "Window",
        "packets": "{count} packets",
        "sha256": "SHA-256",
        "proof": "Filter",
        "quality": "Capture quality",
        "verdict": {"good": "good", "fair": "with caveats", "poor": "limited"},
        "findings": "Findings",
        "none": "No problem was detected.",
        "more": "And {count} more findings (use --limit 0 to see them all).",
        "footer": "PcapAnalyzer {version}, tshark {tshark}. Review before sending.",
        "too_big": "The capture exceeds the {mb} MB maximum (MAX_UPLOAD_MB).",
        "not_found": "No such file: {path}",
        "not_capture": "The file is not a .pcap, .pcapng, or a .gz/.zst of one.",
        "timeout": "The analysis took longer than the maximum time.",
        "tshark": "tshark could not read the capture.",
        "exists": "A file with that name already exists: {path}",
        "unreadable": "The capture could not be read or written.",
        "anonymized": "{packets} packets in {path}",
        "blanked": "{count} packets of an unsupported kind are empty (only time and size).",
        "review": "It reduces the risk, it does not remove it: times, sizes, ports and which machine talks to "
                  "which are still visible. Review the copy before sending it.",
    },
}

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")
_MD_SPECIAL = re.compile(r"([\\`*\[\]<>|#!~])")
_MAX_FIELD = 300
_MIN_REAL_EPOCH = 946684800  # 2000-01-01


class CliError(Exception):
    """The capture could not be analysed; the message is for the person."""


def clean(value: object) -> str:
    """Untrusted text from the capture on one line, without control characters."""
    text = _CONTROL.sub(" ", str(value))
    text = " ".join(text.split())
    return text if len(text) <= _MAX_FIELD else text[: _MAX_FIELD - 1] + "…"


def md(value: object) -> str:
    return _MD_SPECIAL.sub(r"\\\1", clean(value))


def _utc(epoch: Optional[float]) -> Optional[str]:
    if not epoch or epoch < _MIN_REAL_EPOCH:  # synthetic captures start at epoch 0
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _duration(seconds: float) -> str:
    if seconds < 60:
        return "%.1f s" % seconds
    minutes = int(seconds // 60)
    if minutes < 60:
        return "%d min %d s" % (minutes, round(seconds % 60))
    return "%d h %d min" % (minutes // 60, minutes % 60)


def short_version(raw: str) -> str:
    """'TShark (Wireshark) 4.2.2 (Git v4.2.2 ...)' -> '4.2.2'."""
    match = re.search(r"\d+\.\d+(?:\.\d+)?", raw or "")
    return match.group(0) if match else clean(raw)


def ranked_issues(analysis: AnalysisResult) -> List[Issue]:
    """Most severe first, detector order otherwise."""
    return sorted(analysis.issues, key=lambda issue: _SEVERITY_ORDER.get(issue.severity, 3))


def exit_code(analysis: AnalysisResult) -> int:
    severities = {issue.severity for issue in analysis.issues}
    if "critical" in severities:
        return EXIT_CRITICAL
    if "warning" in severities:
        return EXIT_WARNING
    return EXIT_OK


def _title(issue: Issue, lang: str) -> str:
    return (issue.title_en if lang == "en" and issue.title_en else issue.title)


def _detail(issue: Issue, lang: str) -> str:
    return (issue.detail_en if lang == "en" and issue.detail_en else issue.detail)


def render_text(analysis: AnalysisResult, lang: str, limit: int, markdown: bool) -> str:
    """Human summary; with ``markdown`` the untrusted parts are escaped."""
    words = _TEXT[lang]
    esc = md if markdown else clean
    lines: List[str] = []
    title = words["title"].format(name=esc(analysis.file.name))
    lines.append("## " + title if markdown else title)
    start, end = _utc(analysis.summary.start_time_epoch), _utc(analysis.summary.end_time_epoch)
    duration = _duration(analysis.summary.duration_seconds)
    if lang == "es":
        duration = decimal_comma(duration)
    window = "%s → %s (%s)" % (start, end, duration) if start and end \
        else duration
    window += " · " + words["packets"].format(count=analysis.summary.packets)
    lines.append(("**%s:** %s" if markdown else "%s: %s") % (words["window"], window))
    if analysis.file.sha256:
        lines.append(("**%s:** %s" if markdown else "%s: %s") % (words["sha256"], analysis.file.sha256))
    verdict = words["verdict"].get(analysis.capture_quality.verdict, analysis.capture_quality.verdict)
    lines.append(("**%s:** %s" if markdown else "%s: %s") % (words["quality"], verdict))
    lines.append("")
    lines.append("### " + words["findings"] if markdown else words["findings"].upper())
    issues = ranked_issues(analysis)
    if not issues:
        lines.append(words["none"])
    shown = issues if limit <= 0 else issues[:limit]
    for issue in shown:
        label = _SEVERITY_LABEL[lang].get(issue.severity, issue.severity.upper())
        head = "- [%s] %s" % (label, esc(_title(issue, lang)))
        if issue.conversation:
            conversation = clean(issue.conversation)
            head += " — " + ("`%s`" % conversation.replace("`", "'") if markdown else conversation)
        lines.append(head)
        lines.append("  " + esc(_detail(issue, lang)))
        if issue.proof:
            # Built by the analysis from checked values, so it needs no escaping.
            shown_filter = "`%s`" % issue.proof.filter if markdown else issue.proof.filter
            lines.append("  %s: %s (%s)" % (words["proof"], shown_filter, frames_text(issue.proof, lang)))
    if len(shown) < len(issues):
        lines.append(words["more"].format(count=len(issues) - len(shown)))
    lines.append("")
    footer = words["footer"].format(version=__version__, tshark=short_version(analysis.meta.tshark_version))
    lines.append("_%s_" % footer if markdown else footer)
    return "\n".join(lines) + "\n"


def render_json(analysis: AnalysisResult, full: bool) -> str:
    if full:
        data = analysis.model_dump(mode="json", exclude={"session"})
    else:
        data = analysis.model_dump(
            mode="json", include={"file", "summary", "capture_quality", "issues", "decode_as", "meta"})
        counts: Dict[str, int] = {}
        for issue in analysis.issues:
            counts[issue.severity] = counts.get(issue.severity, 0) + 1
        data["issues_by_severity"] = counts
    data["exit_code"] = exit_code(analysis)
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def _open_capture(path: str, words: dict) -> Tuple[str, bytes]:
    """Real path and first bytes of a usable capture file."""
    real = os.path.realpath(os.path.expanduser(path))
    if not os.path.isfile(real):
        raise CliError(words["not_found"].format(path=clean(path)))
    if os.path.getsize(real) > config.MAX_UPLOAD_MB * 1024 * 1024:
        raise CliError(words["too_big"].format(mb=config.MAX_UPLOAD_MB))
    with open(real, "rb") as handle:
        head = handle.read(8)
    if not looks_like_capture(head):
        raise CliError(words["not_capture"])
    return real, head


def anonymize_file(path: str, output: str, lang: str) -> str:
    """Write the anonymised copy; returns what to tell the person."""
    words = _TEXT[lang]
    real, head = _open_capture(path, words)
    target = os.path.abspath(os.path.expanduser(output))
    if os.path.lexists(target):
        raise CliError(words["exists"].format(path=clean(output)))
    temp_path: Optional[str] = None
    done = False
    try:
        if head[:4] == ZSTD_MAGIC:
            temp_path = decompress_zstd(real)
        result = anonymize_capture(temp_path or real, target)
        done = True
    except (AnonymizeError, CaptureFileError) as exc:
        raise CliError(exc.en if lang == "en" else exc.es)
    except TsharkTimeoutError:
        raise CliError(words["timeout"])
    except (CaptureFormatError, EOFError, OSError, zlib.error):
        raise CliError(words["unreadable"])
    finally:
        for leftover in (temp_path, None if done else target):
            if leftover:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
    lines = [words["anonymized"].format(packets=result.packets, path=target)]
    if result.blanked:
        lines.append(words["blanked"].format(count=result.blanked))
    lines.append(words["review"])
    return "\n".join(lines) + "\n"


def analyze_file(tshark: str, path: str, decode_as: Sequence[str], lang: str) -> AnalysisResult:
    words = _TEXT[lang]
    real, head = _open_capture(path, words)
    size = os.path.getsize(real)
    try:
        rules = parse_decode_as(list(decode_as))
    except DecodeAsError as exc:
        raise CliError(str(exc))
    temp_path: Optional[str] = None
    try:
        if head[:4] == ZSTD_MAGIC:
            try:
                temp_path = decompress_zstd(real)
            except CaptureFileError as exc:
                raise CliError(exc.en if lang == "en" else exc.es)
        with use_lang(lang):
            return analyze_pcap(tshark, temp_path or real, os.path.basename(real), size,
                                decode_as=rules, sha256=file_sha256(real))
    except TsharkTimeoutError:
        raise CliError(words["timeout"])
    except TsharkError:
        raise CliError(words["tshark"])
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="PcapAnalyzer without the web interface. The capture never leaves this machine. "
                    "Exit code: 0 ok, 1 warning, 2 critical, 3 error.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="Analyse a .pcap/.pcapng (also .gz or .zst).")
    analyze.add_argument("capture", help="Path of the capture file.")
    output = analyze.add_mutually_exclusive_group()
    output.add_argument("--json", dest="format", action="store_const", const="json",
                        help="JSON: summary, capture quality and findings.")
    output.add_argument("--markdown", dest="format", action="store_const", const="markdown",
                        help="Markdown ready to paste into a ticket.")
    analyze.add_argument("--full", action="store_true",
                         help="With --json: the whole analysis, including DNS queries, HTTP requests and the "
                              "packet list.")
    analyze.add_argument("--decode-as", action="append", default=[], metavar="RULE",
                         help="Wireshark 'Decode As' rule such as tcp.port==8443,http (repeatable).")
    analyze.add_argument("--lang", choices=("es", "en"), default="en", help="Language of the findings.")
    analyze.add_argument("--limit", type=int, default=20,
                         help="Findings shown in the text and Markdown outputs (0 = all). Default 20.")
    analyze.add_argument("--output", "-o", metavar="FILE", help="Write the result to FILE instead of stdout.")
    anonymize = sub.add_parser(
        "anonymize", help="Write a copy without addresses, names or contents, to share it. Does not need tshark.")
    anonymize.add_argument("capture", help="Path of the capture file.")
    anonymize.add_argument("--output", "-o", metavar="FILE", required=True,
                           help="Path of the new .pcapng. An existing file is never overwritten.")
    anonymize.add_argument("--lang", choices=("es", "en"), default="en", help="Language of the messages.")
    parser.add_argument("--version", action="version", version="PcapAnalyzer %s" % __version__)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "anonymize":
        try:
            sys.stdout.write(anonymize_file(args.capture, args.output, args.lang))
        except CliError as exc:
            sys.stderr.write(str(exc) + "\n")
            return EXIT_ERROR
        return EXIT_OK
    if args.full and args.format != "json":
        sys.stderr.write("--full only applies to --json.\n")
        return EXIT_ERROR
    tshark = find_tshark()
    if tshark is None:
        sys.stderr.write(install_instructions() + "\n")
        return EXIT_ERROR
    try:
        analysis = analyze_file(tshark, args.capture, args.decode_as, args.lang)
    except CliError as exc:
        sys.stderr.write(str(exc) + "\n")
        return EXIT_ERROR
    if args.format == "json":
        text = render_json(analysis, args.full)
    else:
        text = render_text(analysis, args.lang, args.limit, markdown=args.format == "markdown")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return exit_code(analysis)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
