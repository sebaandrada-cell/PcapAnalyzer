"""Wi-Fi airtime: transmitters stuck at low data rates and busy channels.

A transmitter whose data frames go out at a few Mbit/s needs many times the
airtime of one at 100+ Mbit/s for the same traffic, and slows everyone on the
channel: it is far from the access point, fighting interference, or an old
802.11b/g device. Channel utilisation comes from the QBSS Load element that
access points put in their beacons (0-255 of the time the radio found the
medium busy), so it is the AP's own measurement, not the capture's.
Thresholds (WIFI_LOW_RATE_MBPS, WIFI_CHANNEL_BUSY_*) are provisional.
"""
from __future__ import annotations

from typing import Dict, List

from .. import config
from ..models import Issue


def _median_rate(rates: Dict[float, int]) -> float:
    total = sum(rates.values())
    seen = 0
    for rate in sorted(rates):
        seen += rates[rate]
        if seen * 2 >= total:
            return rate
    return 0.0


def _low_rates(wifi) -> List[Issue]:
    issues: List[Issue] = []
    for mac, tx in sorted(wifi.transmitters.items()):
        total = sum(tx.rates.values())
        if total < config.WIFI_MIN_DATA_FRAMES:
            continue
        med = _median_rate(tx.rates)
        if med >= config.WIFI_LOW_RATE_MBPS:
            continue
        low = sum(n for rate, n in tx.rates.items() if rate < config.WIFI_LOW_RATE_MBPS)
        pct = 100.0 * low / total
        legacy_b = sum(n for rate, n in tx.rates.items() if rate in (1.0, 2.0, 5.5, 11.0))
        channel = " (canal %d)" % tx.channel if tx.channel is not None else ""
        channel_en = " (channel %d)" % tx.channel if tx.channel is not None else ""
        issues.append(Issue(
            id="wifi-low-rate-%s" % mac,
            type="wifi_low_data_rate",
            severity="warning",
            title="%s transmite a velocidad muy baja (mediana %g Mbit/s)" % (mac, med),
            detail=(
                "%s mandó el %.0f %% de sus %d tramas de datos por debajo de %g Mbit/s%s. Cada trama "
                "lenta ocupa el aire mucho más tiempo y frena a todos los equipos del canal. Suele "
                "ser un cliente lejos del punto de acceso o con interferencias, o un equipo antiguo "
                "802.11b/g.%s Sube la velocidad mínima (básica) del SSID para que los clientes "
                "lejanos pasen a otro AP, y comprueba la señal de este equipo."
                % (mac, pct, total, config.WIFI_LOW_RATE_MBPS, channel,
                   " %d tramas fueron a velocidades de 802.11b (1-11 Mbit/s)." % legacy_b if legacy_b else "")
            ),
            title_en="%s transmits at a very low rate (median %g Mbit/s)" % (mac, med),
            detail_en=(
                "%s sent %.0f%% of its %d data frames below %g Mbit/s%s. Each slow frame holds the "
                "air much longer and slows every device on the channel. Usually a client far from "
                "the access point or facing interference, or an old 802.11b/g device.%s Raise the "
                "SSID's minimum (basic) rate so distant clients move to another AP, and check this "
                "device's signal."
                % (mac, pct, total, config.WIFI_LOW_RATE_MBPS, channel_en,
                   " %d frames went at 802.11b rates (1-11 Mbit/s)." % legacy_b if legacy_b else "")
            ),
            evidence={"transmitter": mac, "data_frames": total, "median_mbps": med,
                      "low_rate_pct": round(pct, 1), "legacy_b_frames": legacy_b,
                      "channel": tx.channel},
        ))
    return issues


def _busy_channels(wifi) -> List[Issue]:
    per_channel: Dict[int, int] = {}
    for bss in wifi.bss.values():
        if bss.channel is not None:
            per_channel[bss.channel] = per_channel.get(bss.channel, 0) + 1
    issues: List[Issue] = []
    for bssid, bss in sorted(wifi.bss.items()):
        if bss.load_samples < config.WIFI_MIN_BEACONS:
            continue
        avg = 100.0 * bss.load_sum / bss.load_samples / 255.0
        if avg < config.WIFI_CHANNEL_BUSY_WARN_PCT:
            continue
        peak = 100.0 * bss.load_max / 255.0
        neighbours = per_channel.get(bss.channel, 1) - 1 if bss.channel is not None else 0
        where = " en el canal %d" % bss.channel if bss.channel is not None else ""
        where_en = " on channel %d" % bss.channel if bss.channel is not None else ""
        issues.append(Issue(
            id="wifi-channel-busy-%s" % bssid,
            type="wifi_channel_busy",
            severity="critical" if avg >= config.WIFI_CHANNEL_BUSY_CRIT_PCT else "warning",
            title="Canal Wi-Fi saturado%s (%.0f %% ocupado según %s)" % (where, avg, bssid),
            detail=(
                "El punto de acceso %s anuncia en sus balizas que el canal%s está ocupado de media el "
                "%.0f %% del tiempo (pico %.0f %%), con hasta %d clientes asociados. Por encima del "
                "50 %% la latencia sube y los reintentos se disparan.%s Cambia de canal, baja la "
                "potencia de los AP que se pisan o usa 5 GHz con canales de 20/40 MHz."
                % (bssid, where, avg, peak, bss.stations_max,
                   " En la captura se oyen otros %d puntos de acceso en el mismo canal." % neighbours
                   if neighbours else "")
            ),
            title_en="Busy Wi-Fi channel%s (%.0f%% used according to %s)" % (where_en, avg, bssid),
            detail_en=(
                "Access point %s announces in its beacons that the channel%s is busy %.0f%% of the "
                "time on average (peak %.0f%%), with up to %d associated clients. Above 50%% latency "
                "rises and retries soar.%s Change channel, lower the power of overlapping APs or "
                "use 5 GHz with 20/40 MHz channels."
                % (bssid, where_en, avg, peak, bss.stations_max,
                   " The capture hears %d other access points on the same channel." % neighbours
                   if neighbours else "")
            ),
            evidence={"bssid": bssid, "channel": bss.channel, "avg_utilisation_pct": round(avg, 1),
                      "peak_utilisation_pct": round(peak, 1), "stations_max": bss.stations_max,
                      "beacons": bss.load_samples, "other_aps_same_channel": neighbours},
        ))
    return issues


def detect(state) -> List[Issue]:
    return _low_rates(state.wifi) + _busy_channels(state.wifi)
