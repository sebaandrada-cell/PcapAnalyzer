import type { Issue } from '../api'
import { commonTitle, groupIssues } from '../issueGuide'
import { useSettings } from '../settings'
import { sortForSymptom, type Symptom } from '../symptoms'

const SHOWN = 3

interface Props {
  issues: Issue[]
  symptom: Symptom | null
  onOpen: (issue: Issue) => void
  onOpenAll: () => void
}

/** The first findings on the summary, each one a step away from its guide. */
export default function TopIssues({ issues, symptom, onOpen, onOpenAll }: Props) {
  const { t, lang } = useSettings()
  if (issues.length === 0) return null
  const titleOf = (issue: Issue) => (lang === 'en' && issue.title_en) || issue.title
  return (
    <section className="card top-issues" aria-labelledby="top-issues-title">
      <h2 className="card-title" id="top-issues-title">{t('topIssues.title')}</h2>
      <ul>
        {groupIssues(sortForSymptom(issues, symptom)).slice(0, SHOWN).map((group) => {
          const first = group.issues[0]
          const title = commonTitle(group.issues.map(titleOf)) ?? titleOf(first)
          return (
            <li key={group.type}>
              <span className={`badge ${group.severity}`}>{t(`issues.${group.severity}`)}</span>
              <span className="top-issue-title">
                {title}
                {group.issues.length > 1 && <span className="case-meta"> · {t('issues.cases', { n: group.issues.length })}</span>}
              </span>
              <button type="button" className="chip small" aria-label={t('topIssues.openLabel', { title })} onClick={() => onOpen(first)}>
                {t('topIssues.open')}
              </button>
            </li>
          )
        })}
      </ul>
      <button type="button" onClick={onOpenAll}>
        {issues.length === 1 ? t('topIssues.one') : t('topIssues.all', { count: issues.length })}
      </button>
    </section>
  )
}
