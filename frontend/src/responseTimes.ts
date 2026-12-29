// Data for the response-time chart. Pure module: `node --test src/responseTimes.test.ts`.
import type { ResponsePoint, ServiceTiming } from './api.ts'

/** Log scale: a 0 ms answer still needs a place on it. */
export const MIN_WAIT_MS = 0.1

export interface ChartPoint {
  t: number
  wait: number
  waitMs: number
  frame: number
  stream: number
}

export function servicePoints(points: readonly ResponsePoint[], service: number): ChartPoint[] {
  return points
    .filter((p) => p.service === service)
    .map((p) => ({ t: p.t, wait: Math.max(MIN_WAIT_MS, p.wait_ms), waitMs: p.wait_ms, frame: p.frame, stream: p.stream_id }))
}

/** Powers of ten that enclose the waits, at least two of them. */
export function waitTicks(points: readonly ChartPoint[]): number[] {
  if (!points.length) return [1, 10]
  let low = Infinity
  let high = -Infinity
  for (const p of points) {
    low = Math.min(low, p.wait)
    high = Math.max(high, p.wait)
  }
  const first = Math.floor(Math.log10(low) + 1e-9)
  const last = Math.max(first + 1, Math.ceil(Math.log10(high) - 1e-9))
  return Array.from({ length: last - first + 1 }, (_, i) => Number((10 ** (first + i)).toPrecision(1)))
}

export const serviceLabel = (s: ServiceTiming): string =>
  s.name ? `${s.name}:${s.port}` : s.server.includes(':') ? `[${s.server}]:${s.port}` : `${s.server}:${s.port}`

/** The packets around one answer, in its own conversation. */
export const answerFilter = (stream: number, frame: number): string =>
  `tcp.stream == ${stream} && frame.number <= ${frame + 10} && frame.number >= ${Math.max(1, frame - 200)}`
