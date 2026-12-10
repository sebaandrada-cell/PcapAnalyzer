// Helpers for the TCP stream graph (backend/app/analysis/stream_graph.py).
import type { StreamGraph, StreamGraphDirection } from './api'

export type GraphDirection = 'ab' | 'ba'

/** The direction that carried the transfer: the one with more bytes. */
export function mainDirection(graph: StreamGraph): GraphDirection {
  return graph.b_to_a.bytes > graph.a_to_b.bytes ? 'ba' : 'ab'
}

export function directionStats(graph: StreamGraph, dir: GraphDirection): StreamGraphDirection {
  return dir === 'ab' ? graph.a_to_b : graph.b_to_a
}

/** "1.2 Mbit/s": decimal units, as network people read them. */
export function formatBps(bps: number, lang: 'es' | 'en' = 'es'): string {
  const units = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']
  let value = bps
  let unit = 0
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000
    unit += 1
  }
  const digits = value >= 100 || unit === 0 ? 0 : 1
  return `${value.toLocaleString(lang === 'es' ? 'es-ES' : 'en-US', { maximumFractionDigits: digits })} ${units[unit]}`
}

export interface ChartRow {
  t: number
  sent: number
  back: number
  inFlight: number | null
  window: number | null
}

/** Rows for the charts, seen from the main direction (sender -> receiver). */
export function chartRows(graph: StreamGraph, dir: GraphDirection): ChartRow[] {
  return graph.points.map((p) =>
    dir === 'ab'
      ? { t: p.t, sent: p.ab_bps, back: p.ba_bps, inFlight: p.ab_in_flight, window: p.ab_window }
      : { t: p.t, sent: p.ba_bps, back: p.ab_bps, inFlight: p.ba_in_flight, window: p.ba_window },
  )
}
