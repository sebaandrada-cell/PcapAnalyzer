// What the traffic chart draws for a stretch of the capture, at the finest
// resolution available. Pure module: `node --test src/trafficView.test.ts`.
import type { PacketRow, TimeSeriesPoint, TrafficWindow } from './api.ts'
import { formatDecimal, formatPlain } from './format.ts'

export type TimeRange = readonly [number, number]
export type TrafficSource = 'rows' | 'series' | 'server'

export interface TrafficPoint {
  /** Start of the interval, seconds from the capture start. */
  t: number
  packets: number
  bytes: number
  retransmissions: number
  /** Frames of the interval; 0 when it has none or they are not known. */
  first: number
  last: number
}

export const MAX_POINTS = 240
export const MIN_SPAN_S = 0.001
const RETRANSMISSION = new Set(['retransmission', 'fast_retransmission'])

/** Smallest 1-2-5 step that covers the span with at most MAX_POINTS intervals. */
export function intervalFor(span: number): number {
  const raw = Math.max(span, MIN_SPAN_S) / MAX_POINTS
  const power = 10 ** Math.floor(Math.log10(raw))
  const step = [1, 2, 5, 10].find((m) => m * power >= raw * (1 - 1e-9)) ?? 10
  return Number((step * power).toPrecision(1))
}

/**
 * Where the points come from. The packet list is exact when it holds the whole
 * capture; the per-second series is enough for long stretches; anything closer
 * has to be read again on the server.
 */
export function trafficSource(range: TimeRange, listComplete: boolean, hasSession: boolean): TrafficSource {
  if (listComplete) return 'rows'
  if (intervalFor(range[1] - range[0]) >= 1 || !hasSession) return 'series'
  return 'server'
}

function empty([start, end]: TimeRange, width: number): TrafficPoint[] {
  const count = Math.max(1, Math.ceil((end - start) / width - 1e-9))
  // Intervals without traffic are drawn as zero: a silence has to be visible.
  return Array.from({ length: count }, (_, i) => ({
    t: Number((start + i * width).toFixed(9)), packets: 0, bytes: 0, retransmissions: 0, first: 0, last: 0,
  }))
}

function add(point: TrafficPoint, packets: number, bytes: number, retransmissions: number, first: number, last: number) {
  point.packets += packets
  point.bytes += bytes
  point.retransmissions += retransmissions
  if (first > 0) point.first = point.first ? Math.min(point.first, first) : first
  if (last > 0) point.last = Math.max(point.last, last)
}

const indexOf = (t: number, start: number, width: number, count: number) =>
  Math.min(count - 1, Math.max(0, Math.floor((t - start) / width + 1e-9)))

export function pointsFromRows(rows: readonly PacketRow[], range: TimeRange): TrafficPoint[] {
  const width = intervalFor(range[1] - range[0])
  const points = empty(range, width)
  for (const row of rows) {
    if (row.time < range[0] || row.time > range[1]) continue
    const retransmitted = row.analysis?.some((flag) => RETRANSMISSION.has(flag)) ? 1 : 0
    add(points[indexOf(row.time, range[0], width, points.length)], 1, row.length, retransmitted, row.number, row.number)
  }
  return points
}

export function pointsFromSeries(series: readonly TimeSeriesPoint[], range: TimeRange): TrafficPoint[] {
  const width = Math.max(1, intervalFor(range[1] - range[0]))
  const start = Math.floor(range[0])
  const points = empty([start, Math.max(start + 1, range[1])], width)
  for (const p of series) {
    if (p.t < start || p.t > range[1]) continue
    add(points[indexOf(p.t, start, width, points.length)], p.packets, p.bytes, p.retransmissions,
      p.first_frame ?? 0, p.last_frame ?? 0)
  }
  return points
}

export function pointsFromWindow(window: TrafficWindow): TrafficPoint[] {
  const points = empty([window.start, window.end], window.width)
  for (const b of window.buckets) {
    add(points[indexOf(b.t, window.start, window.width, points.length)], b.packets, b.bytes, b.retransmissions,
      b.first_frame, b.last_frame)
  }
  return points
}

/** Seconds between two points: the length of each interval. */
export function widthOf(points: readonly TrafficPoint[], range: TimeRange): number {
  return points.length > 1 ? Number((points[1].t - points[0].t).toPrecision(6)) : range[1] - range[0]
}

export function clampRange(start: number, end: number, duration: number): TimeRange {
  const total = Math.max(duration, MIN_SPAN_S)
  const span = Math.min(total, Math.max(MIN_SPAN_S, end - start))
  const from = Math.min(Math.max(0, start), total - span)
  return [from, from + span]
}

/** Half (or double) the stretch, around a moment. */
export function zoomed(range: TimeRange, factor: number, centre: number, duration: number): TimeRange {
  const span = (range[1] - range[0]) * factor
  return clampRange(centre - span / 2, centre + span / 2, duration)
}

export function busiest(points: readonly TrafficPoint[], range: TimeRange): number {
  let best = points[0]
  for (const p of points) if (p.packets > best.packets) best = p
  return best ? best.t + widthOf(points, range) / 2 : (range[0] + range[1]) / 2
}

/** "20 ms", "500 µs", "1 s": a length of time without decimals to spare. */
export function spanLabel(seconds: number): string {
  if (seconds >= 1) return `${formatPlain(Number(seconds.toPrecision(3)))} s`
  if (seconds >= 0.001) return `${formatPlain(Number((seconds * 1000).toPrecision(3)))} ms`
  return `${formatPlain(Number((seconds * 1e6).toPrecision(3)))} µs`
}

/** Moment of the capture with the decimals the stretch needs. */
export function momentLabel(t: number, span: number): string {
  const digits = Math.min(6, Math.max(0, Math.ceil(-Math.log10(span / 20))))
  return `${formatDecimal(t, digits)} s`
}

export const framesFilter = (p: TrafficPoint): string =>
  p.first === p.last ? `frame.number == ${p.first}` : `frame.number >= ${p.first} && frame.number <= ${p.last}`
