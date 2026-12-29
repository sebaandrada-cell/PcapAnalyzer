"""Loss that comes with microbursts (analysis/bursts.py)."""
from __future__ import annotations

from typing import List

from ..analysis.bursts import burst_loss
from ..models import Issue


def _mbps(value: float) -> str:
    return "%.0f" % value if value >= 10 else "%.1f" % value


def detect(state) -> List[Issue]:
    if state.first_ts is None or state.last_ts is None:
        return []
    found = burst_loss(state.bursts, state.last_ts - state.first_ts)
    if found is None:
        return []
    near, calm = 100.0 * found.near_loss / found.near, 100.0 * found.calm_loss / found.calm
    peak, second = _mbps(found.peak_mbps), _mbps(found.second_mbps)
    return [Issue(
        id="microburst-loss",
        type="microburst_loss",
        severity="warning",
        title="Paquetes perdidos en microrráfagas de %s Mbit/s" % peak,
        detail=("Hay %d ráfagas de pocos milisegundos que llegan a %s Mbit/s, aunque en la gráfica por "
                "segundos ese momento se queda en %s Mbit/s. Junto a ellas hay retransmisiones en el %.0f %% "
                "de los intervalos de 100 ms; en el resto, en el %.0f %%. Lo habitual es que un puerto más "
                "lento llene su cola y tire paquetes: mira los descartes de salida (output drops) de los "
                "switches del camino." % (found.bursts, peak, second.replace(".", ","), near, calm)),
        title_en="Packets lost in %s Mbit/s microbursts" % peak,
        detail_en=("There are %d bursts of a few milliseconds that reach %s Mbit/s, although the per-second "
                   "graph shows only %s Mbit/s at that moment. Next to them %.0f%% of the 100 ms intervals "
                   "have retransmissions; elsewhere, %.0f%%. Usually a slower port fills its queue and drops "
                   "packets: check the output drops of the switches on the path."
                   % (found.bursts, peak, second, near, calm)),
        evidence={"bursts": found.bursts, "peak_mbps": round(found.peak_mbps, 1),
                  "same_second_mbps": round(found.second_mbps, 1),
                  "average_mbps": round(found.average_mbps, 2),
                  "loss_near_pct": round(near, 1), "loss_elsewhere_pct": round(calm, 1)},
    )]
