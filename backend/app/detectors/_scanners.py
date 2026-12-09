"""Sources the port-scan detector flags, so other TCP detectors can leave
their probes out (a half-open scan looks like refused or reset handshakes)."""
from __future__ import annotations

from typing import Set

from . import port_scan


def scanning_sources(state) -> Set[str]:
    return {issue.evidence["scanner"] for issue in port_scan.detect(state)}
