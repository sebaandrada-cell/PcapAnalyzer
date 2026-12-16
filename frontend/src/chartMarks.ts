// Findings placed on the traffic chart. Pure module: `node --test src/chartMarks.test.ts`.
import type { AnalysisResult, Severity, TimeSeriesPoint } from './api.ts'
import { issueTime } from './timeline.ts'

/** A finding placed on the chart, `t` in seconds from the capture start. */
export interface ChartMark {
  t: number
  severity: Severity
  label: string
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 3, warning: 2, info: 1 }
const MAX_MARKS = 40

/** Marks snapped to the chart's own points (the axis is by category), worst first per point. */
export function snapMarks(marks: readonly ChartMark[], series: readonly TimeSeriesPoint[]): (ChartMark & { count: number })[] {
  if (series.length === 0) return []
  const byPoint = new Map<number, ChartMark & { count: number }>()
  for (const mark of marks) {
    let best = series[0].t
    for (const point of series) if (Math.abs(point.t - mark.t) < Math.abs(best - mark.t)) best = point.t
    const current = byPoint.get(best)
    if (!current) byPoint.set(best, { ...mark, t: best, count: 1 })
    else {
      current.count += 1
      if (SEVERITY_RANK[mark.severity] > SEVERITY_RANK[current.severity]) {
        current.severity = mark.severity
        current.label = mark.label
      }
    }
  }
  return [...byPoint.values()]
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.t - b.t)
    .slice(0, MAX_MARKS)
}


/** Every finding that has a time, in seconds from the capture start. */
export function issueMarks(result: AnalysisResult, lang: 'es' | 'en'): ChartMark[] {
  const start = result.summary.start_time_epoch
  if (start === null) return []
  const marks: ChartMark[] = []
  for (const issue of result.issues) {
    const place = issueTime(issue, result)
    if (!place) continue
    marks.push({ t: place.t - start, severity: issue.severity, label: (lang === 'en' && issue.title_en) || issue.title })
  }
  return marks
}
