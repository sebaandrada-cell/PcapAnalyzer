"""Decrypt TLS locally with a key log file (SSLKEYLOGFILE) sent with the upload.

Browsers and curl write the session secrets of every TLS connection to the
file named by SSLKEYLOGFILE. ``editcap --inject-secrets`` embeds them in the
capture (a pcapng Decryption Secrets Block), so every later tshark run over
that file (the analysis, packet searches, the AI tools) decrypts the same
sessions with no extra option, and the secrets live and die with the capture:
encrypted at rest in the investigation session, deleted with it.

Only well-formed NSS key log lines are kept; the rest of the upload is
dropped. Nothing of the file is logged or returned, only how many lines were
usable.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from typing import List, Optional, Tuple

from . import config
from .i18n import tr

# NSS key log labels (TLS 1.2 and earlier, and the TLS 1.3 secrets).
_LABELS = (
    "CLIENT_RANDOM", "RSA", "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET", "EXPORTER_SECRET",
)
_LINE = re.compile(r"^(%s) ([0-9a-fA-F]{16,128}) ([0-9a-fA-F]{32,192})$" % "|".join(_LABELS))


class KeylogError(ValueError):
    """The key log cannot be used; the message is safe to show the user."""


def parse_keylog(data: bytes) -> List[str]:
    """The usable NSS key log lines of ``data``, normalised.

    Raises KeylogError when the file is too big or holds no usable line.
    """
    if len(data) > config.MAX_TLS_KEYLOG_KB * 1024:
        raise KeylogError(tr(
            "El fichero de claves TLS supera el máximo de %d KB.",
            "The TLS key log file exceeds the %d KB maximum.",
        ) % config.MAX_TLS_KEYLOG_KB)
    text = data.decode("ascii", errors="replace")
    lines: List[str] = []
    seen = set()
    for raw in text.splitlines():
        match = _LINE.match(raw.strip())
        if match is None:
            continue  # comments, blank lines and anything else are dropped
        line = "%s %s %s" % (match.group(1), match.group(2).lower(), match.group(3).lower())
        if line not in seen:
            seen.add(line)
            lines.append(line)
    if not lines:
        raise KeylogError(tr(
            "El fichero de claves TLS no tiene ninguna línea válida. Debe ser el que "
            "escribe el navegador o curl con la variable SSLKEYLOGFILE.",
            "The TLS key log file has no valid line. It must be the file a browser or "
            "curl writes with the SSLKEYLOGFILE variable.",
        ))
    return lines


def find_editcap(tshark_path: str, tool: str = "editcap") -> Optional[str]:
    """editcap (and mergecap) ship with tshark (same folder in every package we know of)."""
    folder = os.path.dirname(tshark_path)
    for name in (tool, tool + ".exe"):
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def inject_keys(tshark_path: str, pcap_path: str, lines: List[str],
                directory: Optional[str] = None) -> str:
    """Write a pcapng copy of ``pcap_path`` with the secrets embedded.

    Returns the new path; the caller deletes both files. The key log itself
    only touches the disk for the duration of the editcap run (mode 0600).
    """
    editcap = find_editcap(tshark_path)
    if editcap is None:
        raise KeylogError(tr(
            "No se encontró editcap junto a tshark: hace falta para descifrar TLS.",
            "editcap was not found next to tshark: it is needed to decrypt TLS.",
        ))
    folder = directory or os.path.dirname(pcap_path)
    key_fd, key_path = tempfile.mkstemp(dir=folder, suffix=".keys")
    out_fd, out_path = tempfile.mkstemp(dir=folder, suffix=".pcapng")
    os.close(out_fd)
    try:
        with os.fdopen(key_fd, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        proc = subprocess.run(
            [editcap, "--inject-secrets", "tls,%s" % key_path, pcap_path, out_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=config.TSHARK_TIMEOUT_S,
        )
        if proc.returncode != 0:
            raise KeylogError(tr(
                "editcap no pudo añadir las claves TLS a la captura.",
                "editcap could not add the TLS keys to the capture.",
            ))
    except (OSError, subprocess.TimeoutExpired) as exc:
        _remove(out_path)
        raise KeylogError(tr(
            "No se pudieron añadir las claves TLS a la captura.",
            "Could not add the TLS keys to the capture.",
        )) from exc
    except Exception:
        _remove(out_path)
        raise
    finally:
        _remove(key_path)
    return out_path


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def tls_with_keys(tshark_path: str, pcap_path: str, data: bytes) -> Tuple[str, int]:
    """Parse ``data`` and inject it: ``(new_capture_path, usable_lines)``."""
    lines = parse_keylog(data)
    return inject_keys(tshark_path, pcap_path, lines), len(lines)
