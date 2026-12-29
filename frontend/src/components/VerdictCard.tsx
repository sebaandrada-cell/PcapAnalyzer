import { useMemo } from 'react'
import type { AnalysisResult, Issue } from '../api'
import { useSettings } from '../settings'
import type { Symptom } from '../symptoms'
import { buildVerdict } from '../verdict'

interface Props {
  result: AnalysisResult
  symptom: Symptom | null
  /** The failure happened outside the capture. */
  missed?: boolean
  /** Take the user to the finding that backs the verdict. */
  onEvidence: (issue: Issue) => void
}

/** One sentence with the most likely cause, at the top of the dashboard. */
export default function VerdictCard({ result, symptom, missed = false, onEvidence }: Props) {
  const { t, lang } = useSettings()
  const verdict = useMemo(() => buildVerdict(result, symptom, missed), [result, symptom, missed])
  const issue = verdict.issue
  return (
    <section className={`verdict-card conf-${verdict.confidence}`} aria-labelledby="verdict-title">
      <div className="verdict-head">
        <span className="verdict-label">{t('verdict.label')}</span>
        <span className={`verdict-confidence conf-${verdict.confidence}`}>
          <span className="verdict-meter" aria-hidden="true">
            <i /><i /><i />
          </span>
          {t(`verdict.confidence.${verdict.confidence}`)}
        </span>
      </div>
      <h2 id="verdict-title" className="verdict-text">
        {t(verdict.key, { target: verdict.target ?? t('verdict.noTarget') })}
      </h2>
      {issue && (
        <p className="verdict-basis">
          {t('verdict.basis', { title: (lang === 'en' && issue.title_en) || issue.title })}
          {verdict.others > 0 && <> {t('verdict.others', { count: verdict.others })}</>}
        </p>
      )}
      {verdict.reasons.length > 0 && (
        <p className="verdict-why">{verdict.reasons.map((reason) => t(`verdict.why.${reason}`)).join(' ')}</p>
      )}
      {issue && (
        <button type="button" className="chip small" onClick={() => onEvidence(issue)}>
          {t('verdict.evidence')}
        </button>
      )}
    </section>
  )
}
