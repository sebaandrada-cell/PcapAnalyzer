// Where the time of each connection went. Pure module: `node --test src/waterfall.test.ts`.
import type { ConnectionTiming } from './api.ts'

export const PHASES = ['dns', 'connect', 'tls', 'wait', 'receive'] as const
export type Phase = (typeof PHASES)[number]

/** Rows shown before asking for the rest. */
export const FIRST_ROWS = 8

export interface Segment {
  phase: Phase
  ms: number
  /** Share of the scale, 0-100. */
  width: number
}

export const phaseMs = (row: ConnectionTiming, phase: Phase): number | null => row[`${phase}_ms`]

/** The bar of one connection; `scale` is the longest total shown, in ms. */
export function segments(row: ConnectionTiming, scale: number): Segment[] {
  if (scale <= 0) return []
  return PHASES.flatMap((phase) => {
    const ms = phaseMs(row, phase) ?? 0
    return ms > 0 ? [{ phase, ms, width: (ms / scale) * 100 }] : []
  })
}

export function longestPhase(row: ConnectionTiming): Phase {
  return PHASES.reduce((best, phase) => ((phaseMs(row, phase) ?? 0) > (phaseMs(row, best) ?? 0) ? phase : best), 'connect' as Phase)
}

export const connectionLabel = (row: ConnectionTiming): string => {
  const host = row.name ?? row.server
  return host.includes(':') ? `[${host}]:${row.port}` : `${host}:${row.port}`
}

/** The packets of that connection. */
export const connectionFilter = (row: ConnectionTiming): string => `tcp.stream == ${row.stream_id}`
