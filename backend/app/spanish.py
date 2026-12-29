"""Decimal comma for the Spanish texts.

Detectors write their Spanish texts with Python's own formatting, which always
uses a point ("22.2%"), while the dashboard writes "22,2 %" next to them. The
conversion happens once, where the findings are collected, instead of in every
detector.

Only a number followed by a unit is touched. Addresses, protocol versions
("TLS 1.2"), file names and filters keep their points.
"""
from __future__ import annotations

import re

_UNIT = r"(?:%|(?:ms|s|seg|segundos?|min|minutos?|h|horas?|[KMGT]?B|µs|[kKMG]?bps|[kKMG]bit/s|dBm?)\b)"
_NUMBER = r"\d+\.\d+"
_DECIMAL = re.compile(
    # Not the tail of an address, a version, a name or a longer number.
    r"(?<![\w.:/@-])(%s)(?=(?: (?:y|a|o|de) %s)? ?%s)" % (_NUMBER, _NUMBER, _UNIT)
)


def decimal_comma(text: str) -> str:
    """"22.2%" -> "22,2%", "entre 1.5 y 3.0 ms" -> "entre 1,5 y 3,0 ms"."""
    return _DECIMAL.sub(lambda match: match.group(1).replace(".", ","), text)
