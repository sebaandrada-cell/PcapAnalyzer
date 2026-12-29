import type { AnalysisResult, Issue } from '../api'
import { severityCounts } from '../issueGuide'
import type { ReportTab } from '../sectionNav'
import { useSettings } from '../settings'
import ExportMenu from './ExportMenu'
import Tabs, { type TabItem } from './Tabs'

interface Props {
  tabs: readonly ReportTab[]
  value: ReportTab
  onChange: (tab: ReportTab) => void
  hidden: boolean
  issues: Issue[]
  /** Used by the export menu. */
  result: AnalysisResult
  captureFile: File | null
  demo: boolean
}

// Bar that stays at the top of the report: its tabs and the export menu.
export default function ReportNav({ tabs, value, onChange, hidden, issues, result, captureFile, demo }: Props) {
  const { t } = useSettings()
  const counts = severityCounts(issues)
  const items = tabs.map((key): TabItem<ReportTab> => {
    if (key !== 'issues' || issues.length === 0) return { key, label: t(`nav.${key}`) }
    return {
      key,
      label: (
        <>
          {t('nav.issues')}
          <span className={`nav-count${counts.critical > 0 ? ' critical' : counts.warning > 0 ? ' warning' : ''}`}>
            {issues.length}
          </span>
        </>
      ),
      ariaLabel: `${t('nav.issues')}: ${t('nav.issuesCount', { n: issues.length, critical: counts.critical })}`,
    }
  })
  return (
    <div className="section-nav" hidden={hidden}>
      <Tabs id="report" label={t('nav.label')} tabs={items} value={value} onChange={onChange} />
      <ExportMenu result={result} captureFile={captureFile} demo={demo} />
    </div>
  )
}
