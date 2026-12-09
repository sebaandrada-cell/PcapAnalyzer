import { useMemo, useState } from 'react'
import type { AnalysisResult, Severity } from '../api'
import {
  compareAnalyses,
  type IssueDelta,
  type IssueTrend,
  type MetricDelta,
  type MetricTrend,
} from '../compare'
import { formatBytes, formatDecimal, formatDuration } from '../format'
import { useSettings } from '../settings'

interface Props {
  /** The capture on screen (the one with the problem, or "after"). */
  current: AnalysisResult
  /** The known-good capture ("before", or the site that works). */
  reference: AnalysisResult
  onClose: () => void
}

const ISSUE_TREND_CLASS: Record<IssueTrend, string> = {
  new: 'critical',
  worse: 'critical',
  same: 'neutral',
  better: 'ok',
  resolved: 'ok',
}
const METRIC_TREND_CLASS: Record<MetricTrend, string> = {
  worse: 'critical',
  better: 'ok',
  same: 'neutral',
  na: 'neutral',
}

function formatMetric(metric: MetricDelta, value: number | null): string {
  if (value === null) return '—'
  if (metric.unit === 'pct') return `${formatDecimal(value, value < 10 ? 1 : 0)} %`
  return `${formatDecimal(value, value < 10 ? 1 : 0)} ms`
}

// Shows what changed between the capture on screen and a reference one:
// findings by type, key rates and latencies, and protocols. Read-only; the
// rest of the dashboard keeps showing the current capture.
export default function ComparisonPanel({ current, reference, onClose }: Props) {
  const { t, lang } = useSettings()
  // Swapping only changes which side is the baseline of the comparison.
  const [swapped, setSwapped] = useState(false)
  const base = swapped ? current : reference
  const target = swapped ? reference : current
  const comparison = useMemo(() => compareAnalyses(base, target), [base, target])

  const issueLabel = (delta: IssueDelta) => {
    const key = `compare.types.${delta.type}`
    const label = t(key)
    if (label !== key) return label
    return (lang === 'en' && delta.sample.title_en) || delta.sample.title
  }
  const severityBadge = (severity: Severity | null, count: number) =>
    severity === null ? (
      <span className="compare-none">—</span>
    ) : (
      <>
        <span className={`badge ${severity}`}>{t(`issues.${severity}`)}</span>
        <span className="compare-count">×{count}</span>
      </>
    )
  const metricLabel = (metric: MetricDelta) =>
    metric.key === 'srt'
      ? t('compare.metric.srt', { protocol: metric.protocol ?? '' })
      : t(`compare.metric.${metric.key}`)

  const counts = comparison.issues.reduce<Record<IssueTrend, number>>(
    (acc, delta) => ({ ...acc, [delta.trend]: acc[delta.trend] + 1 }),
    { new: 0, worse: 0, same: 0, better: 0, resolved: 0 },
  )
  const describe = (result: AnalysisResult) =>
    `${result.file.name} · ${formatBytes(result.file.size_bytes)} · ${formatDuration(result.summary.duration_seconds)}`

  return (
    <section className="card compare" aria-labelledby="compare-title">
      <div className="compare-head">
        <div>
          <h2 className="card-title" id="compare-title">
            {t('compare.title')}
          </h2>
          <dl className="compare-files">
            <dt>{t('compare.reference')}</dt>
            <dd className="mono">{describe(base)}</dd>
            <dt>{t('compare.current')}</dt>
            <dd className="mono">{describe(target)}</dd>
          </dl>
        </div>
        <div className="compare-actions">
          <button onClick={() => setSwapped((value) => !value)}>{t('compare.swap')}</button>
          <button onClick={onClose}>{t('compare.close')}</button>
        </div>
      </div>

      {comparison.notes.length > 0 && (
        <ul className="compare-notes">
          {comparison.notes.map((note) => (
            <li key={note}>{t(`compare.notes.${note}`)}</li>
          ))}
        </ul>
      )}

      <p className="compare-summary" role="status">
        {comparison.issues.length === 0
          ? t('compare.noIssues')
          : (['new', 'worse', 'better', 'resolved', 'same'] as IssueTrend[])
              .filter((trend) => counts[trend] > 0)
              .map((trend) => t(`compare.count.${trend}`, { n: counts[trend] }))
              .join(' · ')}
      </p>

      {comparison.issues.length > 0 && (
        <>
          <h3 className="compare-section">{t('compare.issuesTitle')}</h3>
          <div className="table-scroll">
            <table className="data-table compare-table">
              <thead>
                <tr>
                  <th>{t('compare.colIssue')}</th>
                  <th>{t('compare.reference')}</th>
                  <th>{t('compare.current')}</th>
                  <th>{t('compare.colChange')}</th>
                </tr>
              </thead>
              <tbody>
                {comparison.issues.map((delta) => (
                  <tr key={delta.type} className={delta.trend === 'same' ? 'compare-dim' : undefined}>
                    <td>{issueLabel(delta)}</td>
                    <td>{severityBadge(delta.refSeverity, delta.refCount)}</td>
                    <td>{severityBadge(delta.curSeverity, delta.curCount)}</td>
                    <td>
                      <span className={`trend trend-${ISSUE_TREND_CLASS[delta.trend]}`}>
                        {t(`compare.trend.${delta.trend}`)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {comparison.metrics.length > 0 && (
        <>
          <h3 className="compare-section">{t('compare.metricsTitle')}</h3>
          <div className="table-scroll">
            <table className="data-table compare-table">
              <thead>
                <tr>
                  <th>{t('compare.colMetric')}</th>
                  <th>{t('compare.reference')}</th>
                  <th>{t('compare.current')}</th>
                  <th>{t('compare.colChange')}</th>
                </tr>
              </thead>
              <tbody>
                {comparison.metrics.map((metric) => (
                  <tr
                    key={metric.protocol ? `srt-${metric.protocol}` : metric.key}
                    className={metric.trend === 'same' || metric.trend === 'na' ? 'compare-dim' : undefined}
                  >
                    <td>{metricLabel(metric)}</td>
                    <td className="num">{formatMetric(metric, metric.ref)}</td>
                    <td className="num">{formatMetric(metric, metric.cur)}</td>
                    <td>
                      <span
                        className={`trend trend-${METRIC_TREND_CLASS[metric.trend]}`}
                        title={t('compare.samples', { ref: metric.refSamples, cur: metric.curSamples })}
                      >
                        {t(`compare.metricTrend.${metric.trend}`)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {comparison.protocols.length > 0 && (
        <>
          <h3 className="compare-section">{t('compare.protocolsTitle')}</h3>
          <ul className="compare-protocols">
            {comparison.protocols.map((delta) => (
              <li key={delta.protocol}>
                <span className="mono">{delta.protocol}</span>{' '}
                {t(`compare.protocol.${delta.change}`, {
                  ref: formatDecimal(delta.refPct, 1),
                  cur: formatDecimal(delta.curPct, 1),
                })}
              </li>
            ))}
          </ul>
        </>
      )}
      <p className="table-foot">{t('compare.foot')}</p>
    </section>
  )
}
