// Findings placed on the traffic chart. Pure module: `node --test src/chartMarks.test.ts`.
import type { AnalysisResult, Severity } from './api.ts'
import { issueTime } from './timeline.ts'

/** A finding placed on the chart, `t` in seconds from the capture start. */
export interface ChartMark {
  t: number
  severity: Severity
  label: string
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
