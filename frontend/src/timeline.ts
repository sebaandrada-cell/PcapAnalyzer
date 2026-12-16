// One time axis for the capture and the firewall log: when each finding of the
// capture happened (from the conversation it belongs to) next to what the
// firewall logged. Pure module: `node --test src/timeline.test.ts`.
import type { AnalysisResult, Issue, Severity } from './api.ts'
import type { LogAction, LogEntry } from './firewallLogs.ts'

export type TimelineSource = 'capture' | 'firewall'

export interface TimelineEvent {
  /** Epoch seconds (UTC). */
  t: number
  source: TimelineSource
  /** Capture: the issue severity. Firewall: the severity its action suggests. */
  severity: Severity
  /** Capture: issue title (untrusted). Firewall: action and rule. */
  label: string
  /** Capture: issue type. Firewall: the log action. */
  code: string
  /** Conversation or 5-tuple, as text (untrusted). */
  flow: string | null
  /** TCP stream of the capture, to open it. */
  streamId: number | null
}

export interface Timeline {
  events: TimelineEvent[]
  /** Capture window, or null when the capture has no real times. */
  captureStart: number | null
  captureEnd: number | null
  /** Axis shown: the capture window with a margin, widened to the events near it. */
  axisStart: number
  axisEnd: number
  /** Events left out because they fall far from the capture. */
  outside: number
  /** Capture findings without a time (no conversation to place them on). */
  untimed: number
  /** Firewall lines without a zone: their time depends on `offsetHours`. */
  unzoned: number
  /** Firewall events beyond the cap. */
  dropped: number
}

/** Firewall lines shown at most; allows are left out when there are too many. */
export const TIMELINE_MAX_FIREWALL = 400
/** Margin around the capture window, and how far from it an event may be and still be shown. */
export const TIMELINE_MARGIN_S = 300
// Synthetic captures start at epoch 0: a date before 2000 is not a real one.
const MIN_REAL_EPOCH = 946684800

const ACTION_SEVERITY: Record<LogAction, Severity> = {
  deny: 'critical', blocked: 'critical', reset: 'warning', timeout: 'warning', close: 'info', allow: 'info',
  other: 'info',
}

function streamOf(issue: Issue): number | null {
  const value = issue.evidence['stream_id'] ?? issue.evidence['tcp_stream']
  return typeof value === 'number' ? value : null
}

const real = (epoch: number | null | undefined): epoch is number =>
  typeof epoch === 'number' && Number.isFinite(epoch) && epoch >= MIN_REAL_EPOCH

/** Text of a log line's flow: "tcp 10.0.0.5:51000 → 10.0.0.9:443". */
export function entryFlow(entry: LogEntry): string | null {
  if (!entry.src && !entry.dst) return null
  const end = (ip: string | null, port: number | null) => `${ip ?? '?'}${port !== null ? `:${port}` : ''}`
  return `${end(entry.src, entry.sport)} → ${end(entry.dst, entry.dport)}`
}

/** Where a capture finding sits in time: its TCP stream, or a conversation with the same endpoints. */
export function issueTime(issue: Issue, result: AnalysisResult): { t: number; streamId: number | null } | null {
  const stream = streamOf(issue)
  if (stream !== null) {
    const conv = result.conversations.tcp.find((c) => c.stream_id === stream)
    if (conv && real(conv.start_time_epoch)) return { t: conv.start_time_epoch, streamId: stream }
  }
  if (issue.conversation) {
    const ends = issue.conversation.split(/\s*<->\s*/)
    if (ends.length === 2) {
      const same = (a: string, b: string) => a === b || a.split(':')[0] === b
      const conv = [...result.conversations.tcp, ...result.conversations.udp].find((c) => {
        const x = `${c.src}:${c.src_port}`
        const y = `${c.dst}:${c.dst_port}`
        return (same(x, ends[0]) && same(y, ends[1])) || (same(x, ends[1]) && same(y, ends[0]))
      })
      if (conv && real(conv.start_time_epoch)) {
        // Only an exact ip:port match names the conversation; an address-only
        // match just places the finding near the first one between the hosts.
        const exact = ends.every((end) => end.includes(':') && !end.includes('::'))
        return { t: conv.start_time_epoch, streamId: exact && 'retransmissions' in conv ? conv.stream_id : null }
      }
    }
  }
  return null
}

/**
 * Builds the timeline. `offsetHours` is the firewall's UTC offset, applied to
 * lines without a time zone (Palo Alto writes the device's local time).
 */
export function buildTimeline(
  result: AnalysisResult,
  entries: readonly LogEntry[],
  offsetHours: number,
  lang: 'es' | 'en' = 'es',
): Timeline {
  const captureStart = real(result.summary.start_time_epoch) ? result.summary.start_time_epoch : null
  const captureEnd = real(result.summary.end_time_epoch) ? result.summary.end_time_epoch : null
  const events: TimelineEvent[] = []
  let untimed = 0
  for (const issue of result.issues) {
    const place = issueTime(issue, result)
    if (!place) {
      untimed++
      continue
    }
    events.push({
      t: place.t,
      source: 'capture',
      severity: issue.severity,
      label: (lang === 'en' && issue.title_en) || issue.title,
      code: issue.type,
      flow: issue.conversation,
      streamId: place.streamId,
    })
  }

  let unzoned = 0
  const firewall: TimelineEvent[] = []
  for (const entry of entries) {
    if (entry.time === null) continue
    if (!entry.zoned) unzoned++
    const t = entry.zoned ? entry.time : entry.time - offsetHours * 3600
    if (!real(t)) continue
    firewall.push({
      t,
      source: 'firewall',
      severity: ACTION_SEVERITY[entry.action],
      label: [entry.rawAction || entry.action, entry.rule ? `(${entry.rule})` : '', entry.detail ?? '']
        .filter(Boolean).join(' '),
      code: entry.action,
      flow: entryFlow(entry),
      streamId: null,
    })
  }

  // Near the capture only: a day of log around ten minutes of capture would hide it.
  let outside = 0
  const near = (event: TimelineEvent) => captureStart === null || captureEnd === null
    || (event.t >= captureStart - TIMELINE_MARGIN_S && event.t <= captureEnd + TIMELINE_MARGIN_S)
  const kept = firewall.filter((event) => {
    if (near(event)) return true
    outside++
    return false
  })
  let dropped = 0
  let shown = kept
  if (kept.length > TIMELINE_MAX_FIREWALL) {
    const notAllow = kept.filter((event) => event.code !== 'allow')
    shown = (notAllow.length > 0 ? notAllow : kept).slice(0, TIMELINE_MAX_FIREWALL)
    dropped = kept.length - shown.length
  }
  events.push(...shown)
  events.sort((a, b) => a.t - b.t || (a.source === b.source ? 0 : a.source === 'capture' ? -1 : 1))

  const times = events.map((event) => event.t)
  const lo = Math.min(...times, ...(captureStart !== null ? [captureStart] : []))
  const hi = Math.max(...times, ...(captureEnd !== null ? [captureEnd] : []))
  const axisStart = Number.isFinite(lo) ? lo : 0
  const axisEnd = Number.isFinite(hi) ? (hi > axisStart ? hi : axisStart + 1) : 1
  return { events, captureStart, captureEnd, axisStart, axisEnd, outside, untimed, unzoned, dropped }
}

/** Browser's UTC offset in hours, the default for unzoned firewall lines. */
export function localOffsetHours(date = new Date()): number {
  return -date.getTimezoneOffset() / 60
}
