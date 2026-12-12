"""Wi-Fi radio problems per transmitter: many retries and weak signal.

Retries: the share of data frames sent again because no ACK came back. A few
percent is normal; well above that the air is congested, there is
interference, or the two ends are too far apart. Signal: the average the
capturing adapter heard, so it describes the link where the capture was
taken; close to the client it approximates what the client hears from the AP.
Thresholds (WIFI_*) are provisional until checked with real captures.
"""
from __future__ import annotations

from typing import List

from .. import config
from ..models import Issue


def _channel(tx) -> str:
    return " (canal %d)" % tx.channel if tx.channel is not None else ""


def _channel_en(tx) -> str:
    return " (channel %d)" % tx.channel if tx.channel is not None else ""


def detect(state) -> List[Issue]:
    issues: List[Issue] = []
    for mac, tx in sorted(state.wifi.transmitters.items()):
        if tx.data_frames < config.WIFI_MIN_DATA_FRAMES:
            continue
        pct = 100.0 * tx.retries / tx.data_frames
        if pct >= config.WIFI_RETRY_WARN_PCT:
            issues.append(Issue(
                id="wifi-retries-%s" % mac,
                type="wifi_retries",
                severity="critical" if pct >= config.WIFI_RETRY_CRIT_PCT else "warning",
                title="Muchos reintentos Wi-Fi de %s (%.0f %%)" % (mac, pct),
                detail=(
                    "%s reenvió %d de sus %d tramas de datos (%.1f %%)%s porque no le llegó el ACK. "
                    "Más allá de un 10 %% la red va lenta y con cortes: hay interferencia, demasiados "
                    "equipos en el mismo canal o el cliente está lejos del punto de acceso. Mira la "
                    "ocupación del canal y la señal antes de tocar nada más."
                    % (mac, tx.retries, tx.data_frames, pct, _channel(tx))
                ),
                title_en="Many Wi-Fi retries from %s (%.0f%%)" % (mac, pct),
                detail_en=(
                    "%s sent %d of its %d data frames again (%.1f%%)%s because no ACK came back. "
                    "Beyond 10%% the network gets slow and drops: interference, too many devices on "
                    "the channel or a client too far from the access point. Check channel use and "
                    "signal first." % (mac, tx.retries, tx.data_frames, pct, _channel_en(tx))
                ),
                evidence={"transmitter": mac, "data_frames": tx.data_frames, "retries": tx.retries,
                          "retry_pct": round(pct, 1), "channel": tx.channel},
            ))
        if tx.signal_frames >= config.WIFI_MIN_DATA_FRAMES:
            avg = tx.signal_sum / tx.signal_frames
            if avg < config.WIFI_SIGNAL_WARN_DBM:
                issues.append(Issue(
                    id="wifi-signal-%s" % mac,
                    type="wifi_weak_signal",
                    severity="critical" if avg < config.WIFI_SIGNAL_CRIT_DBM else "warning",
                    title="Señal Wi-Fi débil de %s (%.0f dBm)" % (mac, avg),
                    detail=(
                        "Desde donde se capturó, %s llega con %.0f dBm de media (mínimo %d dBm)%s. "
                        "Por debajo de -70 dBm la velocidad baja y suben los reintentos; por debajo "
                        "de -80 dBm la conexión se corta. Si se capturó junto al cliente, acerca el "
                        "punto de acceso o añade otro; si se capturó en otro sitio, repite la "
                        "captura al lado del equipo con problemas."
                        % (mac, avg, tx.signal_min, _channel(tx))
                    ),
                    title_en="Weak Wi-Fi signal from %s (%.0f dBm)" % (mac, avg),
                    detail_en=(
                        "Where the capture was taken, %s arrives at %.0f dBm on average (%d dBm "
                        "minimum)%s. Below -70 dBm speed drops and retries rise; below -80 dBm the "
                        "connection breaks. If captured next to the client, move the access point "
                        "closer or add one; otherwise capture again next to the affected device."
                        % (mac, avg, tx.signal_min, _channel_en(tx))
                    ),
                    evidence={"transmitter": mac, "avg_dbm": round(avg, 1), "min_dbm": tx.signal_min,
                              "frames": tx.signal_frames, "channel": tx.channel},
                ))
    return issues
