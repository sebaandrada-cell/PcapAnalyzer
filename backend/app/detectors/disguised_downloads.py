"""Windows executables downloaded over clear-text HTTP under another type.

A response whose body starts with "MZ" (the DOS/PE header) while its URL ends
in ``.pdf`` or ``.jpg``, or its Content-Type says ``application/pdf`` or
``image/jpeg``, is the classic way malware gets past a quick look and past
filters that trust the extension. The body is matched by a tshark display
filter (analysis.engine.scan_executable_downloads): no byte of it is read,
kept or sent to the AI. HTTPS downloads are not visible.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from ..models import Issue

# Content-Types that honestly announce an executable or say nothing specific.
_HONEST_TYPES = frozenset({
    "",
    "application/octet-stream",
    "binary/octet-stream",
    "application/x-octet-stream",
    "application/unknown",
    "application/download",
    "application/x-download",
    "application/force-download",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-ms-dos-executable",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-winexe",
    "application/exe",
    "application/x-exe",
    "application/vnd.microsoft.portable-executable",
})

# Extensions a user or a filter takes for something harmless.
_DECOY_EXTENSIONS = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf",
    "txt", "csv", "json", "xml", "html", "htm", "css", "js",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico", "tif", "tiff",
    "mp3", "mp4", "wav", "avi", "mov", "mkv",
    "zip", "rar", "7z", "gz", "tgz", "tar", "iso",
})

_MAX_LISTED = 5


def _extension(url: str) -> str:
    path = url.split("://", 1)[-1]
    path = path.split("/", 1)[1] if "/" in path else ""
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _claim(content_type: str, url: str) -> Optional[str]:
    """What the response pretends to be, or None if it does not lie."""
    extension = _extension(url)
    if extension in _DECOY_EXTENSIONS:
        return "." + extension
    if content_type not in _HONEST_TYPES:
        return content_type
    return None


def detect(state) -> List[Issue]:
    by_server: Dict[str, dict] = {}
    for download in state.executable_downloads:
        claim = _claim(download.content_type, download.url)
        if claim is None:
            continue
        entry = by_server.setdefault(download.server, {
            "count": 0, "clients": set(), "claims": [], "downloads": [], "streams": []})
        entry["count"] += 1
        entry["clients"].add(download.client)
        if download.stream is not None and download.stream not in entry["streams"] \
                and len(entry["streams"]) < 20:
            entry["streams"].append(download.stream)
        if claim not in entry["claims"]:
            entry["claims"].append(claim)
        if len(entry["downloads"]) < _MAX_LISTED:
            entry["downloads"].append({
                "frame": download.frame, "url": download.url,
                "content_type": download.content_type, "claimed": claim})

    issues: List[Issue] = []
    for idx, (server, entry) in enumerate(sorted(by_server.items())):
        clients = sorted(entry["clients"])
        claims = ", ".join(entry["claims"][:3])
        issues.append(Issue(
            id="disguised-download-%d" % idx,
            type="disguised_executable_download",
            severity="critical",
            title="Ejecutable disfrazado de %s descargado desde %s" % (claims, server),
            detail=(
                "%d descarga(s) HTTP desde %s se presentan como %s, pero el contenido "
                "empieza por «MZ»: es un ejecutable de Windows. Es la forma típica de "
                "colar malware a un usuario o a un filtro que se fía de la extensión. "
                "Revisa con el antivirus el equipo que lo descargó (%s), bloquea ese "
                "servidor y busca el archivo en el disco. PcapAnalyzer solo mira los "
                "primeros bytes dentro de tshark: no guarda el archivo ni lo envía a "
                "la IA." % (entry["count"], server, claims, ", ".join(clients[:5]))
            ),
            title_en="Executable disguised as %s downloaded from %s" % (claims, server),
            detail_en=(
                "%d HTTP download(s) from %s present themselves as %s, but the content "
                "starts with \"MZ\": it is a Windows executable. This is the usual way "
                "to slip malware past a user or a filter that trusts the extension. "
                "Scan the host that downloaded it (%s) with the antivirus, block that "
                "server and look for the file on disk. PcapAnalyzer only checks the "
                "first bytes inside tshark: it does not keep the file or send it to "
                "the AI." % (entry["count"], server, claims, ", ".join(clients[:5]))
            ),
            conversation=server,
            evidence={"server": server, "clients": clients, "count": entry["count"],
                      "claimed": entry["claims"], "downloads": entry["downloads"],
                      "stream_ids": entry["streams"]},
        ))
    return issues
