"""IPsec packets fragmented after encryption (outer ESP or NAT-T datagrams).

The remote gateway has to reassemble them before it can decrypt: one lost
fragment loses the whole packet, and reassembly costs CPU on both ends. The
usual fix is a smaller tunnel MTU or TCP MSS clamping, so that the encrypted
packet fits the path in one piece."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .. import config
from ..models import Issue

_MAX_ISSUES = 10


def _ipsec_peer_pairs(state) -> set:
    return {pair for (kind, pair) in state.tunnels if kind in ("esp", "ike")}


def detect(state) -> List[Issue]:
    peers = _ipsec_peer_pairs(state)
    by_pair: Dict[Tuple[str, str], list] = {}
    for (src, dst, _ip_id, proto), group in state.frag_groups.items():
        pair = tuple(sorted((src, dst)))
        if proto == "50" or (proto == "17" and (group.ipsec_port or pair in peers)):
            by_pair.setdefault(pair, []).append((proto, group))

    issues: List[Issue] = []
    for idx, (pair, groups) in enumerate(sorted(by_pair.items())[:_MAX_ISSUES]):
        datagrams = len(groups)
        incomplete = sum(1 for _, g in groups if g.has_first and not g.has_last)
        largest = max((g.first_len for _, g in groups), default=0)
        protos = {proto for proto, _ in groups}
        encapsulation = "esp" if protos == {"50"} else "nat-t" if protos == {"17"} else "esp+nat-t"
        label = {"esp": "ESP", "nat-t": "ESP en UDP 4500 (NAT-T)",
                 "esp+nat-t": "ESP y NAT-T"}[encapsulation]
        label_en = {"esp": "ESP", "nat-t": "ESP in UDP 4500 (NAT-T)",
                    "esp+nat-t": "ESP and NAT-T"}[encapsulation]
        severity = ("warning" if incomplete or datagrams >= config.IPSEC_FRAG_MIN
                    else "info")
        size_es = (" El primer fragmento mide hasta %d bytes: algún salto del camino "
                   "tiene un MTU de ese tamaño." % largest) if largest else ""
        size_en = (" The first fragment is up to %d bytes: some hop on the path has "
                   "an MTU of that size." % largest) if largest else ""
        lost_es = (" En %d no se vio el fragmento final: si se perdió, el gateway "
                   "remoto descarta el paquete entero." % incomplete) if incomplete else ""
        lost_en = (" %d had no final fragment: if it was lost, the remote gateway "
                   "drops the whole packet." % incomplete) if incomplete else ""
        issues.append(
            Issue(
                id="ipsec-outer-fragmentation-%d" % idx,
                type="ipsec_outer_fragmentation",
                severity=severity,
                title="Paquetes IPsec fragmentados después de cifrar (%d)" % datagrams,
                detail=(
                    "Entre los gateways %s y %s, %d paquete(s) cifrado(s) (%s) se "
                    "fragmentaron en el camino.%s%s El gateway remoto tiene que "
                    "reensamblarlos antes de descifrar, lo que cuesta CPU y rendimiento. "
                    "Suele arreglarse bajando el MTU de la interfaz del túnel o "
                    "ajustando el MSS de TCP en el gateway (MSS clamping), para que "
                    "el paquete cifrado quepa entero."
                    % (pair[0], pair[1], datagrams, label, size_es, lost_es)
                ),
                title_en="IPsec packets fragmented after encryption (%d)" % datagrams,
                detail_en=(
                    "Between gateways %s and %s, %d encrypted packet(s) (%s) were "
                    "fragmented on the path.%s%s The remote gateway must reassemble "
                    "them before decrypting, which costs CPU and throughput. The usual "
                    "fix is a lower MTU on the tunnel interface or TCP MSS clamping on "
                    "the gateway, so that the encrypted packet fits in one piece."
                    % (pair[0], pair[1], datagrams, label_en, size_en, lost_en)
                ),
                conversation="%s <-> %s" % pair,
                evidence={
                    "gateway_a": pair[0],
                    "gateway_b": pair[1],
                    "encapsulation": encapsulation,
                    "datagrams": datagrams,
                    "incomplete": incomplete,
                    "largest_first_fragment": largest,
                },
            )
        )
    return issues
