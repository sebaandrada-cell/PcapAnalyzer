// Compares a capture against a reference one ("before/after", "good site/bad site").
// Pure module (no React): `node --test src/compare.test.ts`.
//
// Both inputs are ordinary analysis results, so nothing new is stored or sent
// to the backend. Findings are matched by issue type, not by address: two
// sites rarely share IPs, and a before/after pair often changes them too.
import type { AnalysisResult, Issue, Severity } from './api.ts'

/** Tuning of what counts as a real change. Kept in one place, never inline. */
export const COMPARE_THRESHOLDS = {
  /** A metric changes when it moves by at least this fraction of the reference... */
  relativeChange: 0.25,
  /** ...and by at least this much in absolute terms, per unit. */
  absoluteChange: { pct: 1, ms: 20 } as Record<MetricUnit, number>,
  /** Fewer samples than this on either side: the value is shown but not judged. */
  minSamples: 5,
  /** An issue type with more instances than this factor x the reference is worse. */
  issueCountFactor: 1.5,
  /** ...and at least this many more (or fewer) instances. */
  issueCountMinDelta: 2,
  /** Protocol share change (percentage points) worth listing. */
  protocolShareChange: 5,
  /** Captures whose durations differ more than this factor get a note. */
  durationRatio: 5,
}

export type MetricUnit = 'pct' | 'ms'
export type IssueTrend = 'new' | 'resolved' | 'worse' | 'better' | 'same'
export type MetricTrend = 'worse' | 'better' | 'same' | 'na'

export interface IssueDelta {
  type: string
  refCount: number
  curCount: number
  refSeverity: Severity | null
  curSeverity: Severity | null
  trend: IssueTrend
  /** Most severe instance, from the current capture when it has one. */
  sample: Issue
}

export interface MetricDelta {
  /** i18n key under compare.metric (or "srt" with `protocol`). */
  key: string
  protocol?: string
  unit: MetricUnit
  ref: number | null
  cur: number | null
  refSamples: number
  curSamples: number
  trend: MetricTrend
}

export interface ProtocolDelta {
  protocol: string
  refPct: number
  curPct: number
  change: 'appeared' | 'gone' | 'changed'
}

export type CompareNote =
  | 'refQualityPoor'
  | 'curQualityPoor'
  | 'durationMismatch'
  | 'sameCapture'
  | 'engineMismatch'

export interface Comparison {
  issues: IssueDelta[]
  metrics: MetricDelta[]
  protocols: ProtocolDelta[]
  notes: CompareNote[]
}

const SEVERITY_RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 }

function worst(issues: Issue[]): Issue | null {
  let best: Issue | null = null
  for (const issue of issues) {
    if (!best || SEVERITY_RANK[issue.severity] > SEVERITY_RANK[best.severity]) best = issue
  }
  return best
}

function groupByType(issues: Issue[]): Map<string, Issue[]> {
  const groups = new Map<string, Issue[]>()
  for (const issue of issues) {
    const list = groups.get(issue.type)
    if (list) list.push(issue)
    else groups.set(issue.type, [issue])
  }
  return groups
}

const TREND_ORDER: Record<IssueTrend, number> = { new: 0, worse: 1, same: 2, better: 3, resolved: 4 }

export function compareIssues(reference: Issue[], current: Issue[]): IssueDelta[] {
  const ref = groupByType(reference)
  const cur = groupByType(current)
  const types = new Set([...ref.keys(), ...cur.keys()])
  const deltas: IssueDelta[] = []
  const { issueCountFactor, issueCountMinDelta } = COMPARE_THRESHOLDS
  for (const type of types) {
    const refList = ref.get(type) ?? []
    const curList = cur.get(type) ?? []
    const refWorst = worst(refList)
    const curWorst = worst(curList)
    const refCount = refList.length
    const curCount = curList.length
    let trend: IssueTrend
    if (refCount === 0) trend = 'new'
    else if (curCount === 0) trend = 'resolved'
    else if (SEVERITY_RANK[curWorst!.severity] > SEVERITY_RANK[refWorst!.severity]) trend = 'worse'
    else if (SEVERITY_RANK[curWorst!.severity] < SEVERITY_RANK[refWorst!.severity]) trend = 'better'
    else if (curCount >= refCount * issueCountFactor && curCount - refCount >= issueCountMinDelta) trend = 'worse'
    else if (refCount >= curCount * issueCountFactor && refCount - curCount >= issueCountMinDelta) trend = 'better'
    else trend = 'same'
    deltas.push({
      type,
      refCount,
      curCount,
      refSeverity: refWorst?.severity ?? null,
      curSeverity: curWorst?.severity ?? null,
      trend,
      sample: (curWorst ?? refWorst)!,
    })
  }
  const rank = (d: IssueDelta) => SEVERITY_RANK[d.curSeverity ?? d.refSeverity ?? 'info']
  return deltas.sort(
    (a, b) => TREND_ORDER[a.trend] - TREND_ORDER[b.trend] || rank(b) - rank(a) || a.type.localeCompare(b.type),
  )
}

// ---- metrics ----------------------------------------------------------------

interface Measure {
  value: number | null
  samples: number
}

function median(values: number[]): number | null {
  if (values.length === 0) return null
  const sorted = [...values].sort((a, b) => a - b)
  const mid = sorted.length >> 1
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

const finite = (value: number | null | undefined): value is number =>
  typeof value === 'number' && Number.isFinite(value)

function ratio(part: number, total: number): Measure {
  return { value: total > 0 ? (100 * part) / total : null, samples: total }
}

function medianOf(values: (number | null | undefined)[]): Measure {
  const usable = values.filter(finite)
  return { value: median(usable), samples: usable.length }
}

/** Metric key -> how to read it from one analysis (all of them: higher is worse). */
const METRICS: { key: string; unit: MetricUnit; read: (r: AnalysisResult) => Measure }[] = [
  {
    key: 'tcpRetransmissions',
    unit: 'pct',
    read: (r) => {
      const tcp = r.conversations.tcp
      const resent = tcp.reduce((sum, c) => sum + c.retransmissions, 0)
      return ratio(resent, tcp.reduce((sum, c) => sum + c.packets, 0))
    },
  },
  {
    key: 'tcpLost',
    unit: 'pct',
    read: (r) => {
      const tcp = r.conversations.tcp
      return ratio(tcp.reduce((sum, c) => sum + (c.lost_segments ?? 0), 0), tcp.reduce((sum, c) => sum + c.packets, 0))
    },
  },
  { key: 'tcpHandshakeRtt', unit: 'ms', read: (r) => medianOf(r.conversations.tcp.map((c) => c.handshake_rtt_ms)) },
  { key: 'tcpAckRtt', unit: 'ms', read: (r) => medianOf(r.conversations.tcp.map((c) => c.rtt_avg_ms)) },
  {
    key: 'tcpZeroWindow',
    unit: 'pct',
    read: (r) => ratio(r.conversations.tcp.filter((c) => c.zero_window_events > 0).length, r.conversations.tcp.length),
  },
  {
    key: 'tcpResets',
    unit: 'pct',
    read: (r) => ratio(r.conversations.tcp.filter((c) => (c.resets_midstream ?? 0) > 0).length, r.conversations.tcp.length),
  },
  {
    key: 'dnsFailed',
    unit: 'pct',
    read: (r) =>
      ratio(
        r.dns_queries.filter((q) => q.status === 'unanswered' || q.status === 'servfail').length,
        r.dns_queries.length,
      ),
  },
  { key: 'dnsSlow', unit: 'pct', read: (r) => ratio(r.dns_queries.filter((q) => q.status === 'slow').length, r.dns_queries.length) },
  { key: 'dnsLatency', unit: 'ms', read: (r) => medianOf(r.dns_queries.map((q) => q.latency_ms)) },
  {
    key: 'httpErrors',
    unit: 'pct',
    read: (r) => {
      const answered = r.http_requests.filter((h) => h.status !== null)
      return ratio(answered.filter((h) => (h.status ?? 0) >= 500).length, answered.length)
    },
  },
  { key: 'httpLatency', unit: 'ms', read: (r) => medianOf(r.http_requests.map((h) => h.response_ms)) },
  { key: 'tlsAlerts', unit: 'pct', read: (r) => ratio(r.tls_sessions.filter((s) => s.alert).length, r.tls_sessions.length) },
  {
    key: 'dhcpFailed',
    unit: 'pct',
    read: (r) => {
      const leases = r.dhcp_leases ?? []
      return ratio(
        leases.filter((l) => l.status === 'nak' || l.status === 'no_offer' || l.status === 'declined').length,
        leases.length,
      )
    },
  },
]

/** Every metric here is "higher is worse": loss, latency, failure rates. */
export function metricTrend(ref: Measure, cur: Measure, unit: MetricUnit): MetricTrend {
  const { minSamples, relativeChange, absoluteChange } = COMPARE_THRESHOLDS
  if (ref.value === null || cur.value === null) return 'na'
  if (ref.samples < minSamples || cur.samples < minSamples) return 'na'
  const delta = cur.value - ref.value
  if (Math.abs(delta) < absoluteChange[unit]) return 'same'
  const base = Math.max(Math.abs(ref.value), Math.abs(cur.value))
  if (base > 0 && Math.abs(delta) / base < relativeChange) return 'same'
  return delta > 0 ? 'worse' : 'better'
}

function delta(key: string, unit: MetricUnit, ref: Measure, cur: Measure, protocol?: string): MetricDelta {
  return {
    key,
    ...(protocol ? { protocol } : {}),
    unit,
    ref: ref.value,
    cur: cur.value,
    refSamples: ref.samples,
    curSamples: cur.samples,
    trend: metricTrend(ref, cur, unit),
  }
}

export function compareMetrics(reference: AnalysisResult, current: AnalysisResult): MetricDelta[] {
  const out: MetricDelta[] = []
  for (const metric of METRICS) {
    const ref = metric.read(reference)
    const cur = metric.read(current)
    // Nothing to say when neither capture has the traffic this metric needs.
    if (ref.samples === 0 && cur.samples === 0) continue
    out.push(delta(metric.key, metric.unit, ref, cur))
  }
  // Service response time per protocol (Wireshark SRT): only protocols in both.
  const refSrt = new Map(reference.service_response_times.map((s) => [s.protocol, s]))
  for (const srt of current.service_response_times) {
    const before = refSrt.get(srt.protocol)
    if (!before) continue
    out.push(
      delta(
        'srt',
        'ms',
        { value: before.avg_ms, samples: before.samples },
        { value: srt.avg_ms, samples: srt.samples },
        srt.protocol,
      ),
    )
  }
  return out
}

export function compareProtocols(reference: AnalysisResult, current: AnalysisResult): ProtocolDelta[] {
  const ref = new Map(reference.protocols.map((p) => [p.protocol, p.packet_pct]))
  const cur = new Map(current.protocols.map((p) => [p.protocol, p.packet_pct]))
  const out: ProtocolDelta[] = []
  for (const protocol of new Set([...ref.keys(), ...cur.keys()])) {
    const refPct = ref.get(protocol) ?? 0
    const curPct = cur.get(protocol) ?? 0
    if (!ref.has(protocol)) out.push({ protocol, refPct, curPct, change: 'appeared' })
    else if (!cur.has(protocol)) out.push({ protocol, refPct, curPct, change: 'gone' })
    else if (Math.abs(curPct - refPct) >= COMPARE_THRESHOLDS.protocolShareChange)
      out.push({ protocol, refPct, curPct, change: 'changed' })
  }
  const order = { appeared: 0, gone: 1, changed: 2 }
  return out.sort(
    (a, b) =>
      order[a.change] - order[b.change] ||
      Math.max(b.refPct, b.curPct) - Math.max(a.refPct, a.curPct) ||
      a.protocol.localeCompare(b.protocol),
  )
}

export function compareNotes(reference: AnalysisResult, current: AnalysisResult): CompareNote[] {
  const notes: CompareNote[] = []
  if (
    reference.file.name === current.file.name &&
    reference.file.size_bytes === current.file.size_bytes &&
    reference.summary.packets === current.summary.packets
  )
    notes.push('sameCapture')
  if (reference.capture_quality?.verdict === 'poor') notes.push('refQualityPoor')
  if (current.capture_quality?.verdict === 'poor') notes.push('curQualityPoor')
  const a = reference.summary.duration_seconds
  const b = current.summary.duration_seconds
  if (a > 0 && b > 0 && Math.max(a, b) / Math.min(a, b) > COMPARE_THRESHOLDS.durationRatio)
    notes.push('durationMismatch')
  if (reference.meta.engine_version !== current.meta.engine_version) notes.push('engineMismatch')
  return notes
}

export function compareAnalyses(reference: AnalysisResult, current: AnalysisResult): Comparison {
  return {
    issues: compareIssues(reference.issues, current.issues),
    metrics: compareMetrics(reference, current),
    protocols: compareProtocols(reference, current),
    notes: compareNotes(reference, current),
  }
}
