import type { AnalysisResult, Severity } from '../api'
import { formatDuration, formatNumber } from '../format'
import { SEVERITIES, severityCounts } from '../issueGuide'
import { useSettings } from '../settings'

interface Props {
  result: AnalysisResult
  /** Jump to the problem list, filtered by one severity or showing all of them. */
  onGoToIssues?: (severity: Severity | null) => void
}

export default function MetricCards({ result, onGoToIssues }: Props) {
  const { t } = useSettings()
  const { summary, issues } = result
  const problemCount = issues.length
  const counts = severityCounts(issues)
  const linked = Boolean(onGoToIssues) && problemCount > 0
  return (
    <div className="metrics">
      <div className="metric">
        <div className="label">{t('metrics.packets')}</div>
        <div className="value">{formatNumber(summary.packets)}</div>
      </div>
      <div className="metric">
        <div className="label">{t('metrics.duration')}</div>
        <div className="value">{formatDuration(summary.duration_seconds)}</div>
      </div>
      <div className="metric">
        <div className="label">{t('metrics.conversations')}</div>
        <div className="value">{formatNumber(summary.conversations)}</div>
      </div>
      <div className={`metric${problemCount > 0 ? ' alert' : ''}${linked ? ' linked' : ''}`}>
        {linked ? (
          <button type="button" className="metric-link" onClick={() => onGoToIssues?.(null)} title={t('metrics.problemsGo')}>
            <span className="label">{t('metrics.problems')}</span>
            <span className="value">
              {formatNumber(problemCount)}
              <span className="metric-arrow" aria-hidden="true"> ↓</span>
            </span>
          </button>
        ) : (
          <>
            <div className="label">{t('metrics.problems')}</div>
            <div className="value">{formatNumber(problemCount)}</div>
          </>
        )}
        {linked && (
          <div className="metric-severities">
            {SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) => (
              <button
                key={severity}
                type="button"
                className={`badge ${severity} badge-button`}
                onClick={() => onGoToIssues?.(severity)}
                aria-label={t('metrics.problemsSeverity', { label: `${counts[severity]} ${t(`issues.${severity}`)}` })}
              >
                {t(`issues.${severity}`)} · {counts[severity]}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
