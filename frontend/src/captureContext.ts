// Three optional answers about the problem: who has it, when it happened and
// where the capture was taken. The time tells whether the capture covers the
// failure at all, and the place changes how the times are read. They stay in
// this page: nothing is sent or stored.
// Pure module: `node --test src/captureContext.test.ts`.
import type { Summary } from './api.ts'

export const WHO = ['one', 'several', 'all'] as const
export const WHEN = ['during', 'time', 'before'] as const
export const WHERE = ['client', 'middle', 'server'] as const

export interface CaptureContext {
  who: (typeof WHO)[number] | null
  when: (typeof WHEN)[number] | null
  /** "10:32", in the clock of this computer; only with `when: 'time'`. */
  time: string
  where: (typeof WHERE)[number] | null
}

export const EMPTY_CONTEXT: CaptureContext = { who: null, when: null, time: '', where: null }

/** People give an approximate time: this much on each side still counts. */
export const MOMENT_MARGIN_S = 120

export type Moment =
  /** Nothing to check: no time given, or the capture carries no date. */
  | { status: 'unknown' }
  /** The failure is not in the capture. */
  | { status: 'missed' }
  /** Seconds of the capture around that time; `whole` when that is all of it. */
  | { status: 'covered'; from: number; to: number; whole: boolean }

export function parseTime(time: string): [number, number] | null {
  const match = /^([01]\d|2[0-3]):([0-5]\d)/.exec(time)
  return match ? [Number(match[1]), Number(match[2])] : null
}

export function answered(context: CaptureContext): number {
  const when = context.when === 'time' ? parseTime(context.time) !== null : context.when !== null
  return [context.who !== null, when, context.where !== null].filter(Boolean).length
}

type Span = Pick<Summary, 'start_time_epoch' | 'end_time_epoch' | 'duration_seconds'>

/** Where the failure falls in the capture. */
export function momentOf(context: CaptureContext, summary: Span): Moment {
  if (context.when === 'before') return { status: 'missed' }
  const clock = context.when === 'time' ? parseTime(context.time) : null
  const start = summary.start_time_epoch
  // Some captures count from 1970: their hours mean nothing.
  if (!clock || start === null || start < 86400 * 365) return { status: 'unknown' }
  const end = summary.end_time_epoch ?? start + summary.duration_seconds
  const first = new Date(start * 1000)
  // A capture can last days, or cross midnight: try that hour on each day and
  // keep the last one the capture covers.
  let found: Moment = { status: 'missed' }
  for (let day = -1; day <= Math.ceil((end - start) / 86400) + 1 && day < 1000; day += 1) {
    const at = new Date(first.getFullYear(), first.getMonth(), first.getDate() + day, clock[0], clock[1]).getTime() / 1000
    const from = Math.max(start, at - MOMENT_MARGIN_S)
    const to = Math.min(end, at + 60 + MOMENT_MARGIN_S)
    if (from <= to) {
      found = { status: 'covered', from: from - start, to: to - start, whole: from === start && to === end }
    }
  }
  return found
}

/** Display filter for the packets of that moment. */
export function momentFilter(from: number, to: number): string {
  return `frame.time_relative >= ${from.toFixed(3)} && frame.time_relative <= ${to.toFixed(3)}`
}
