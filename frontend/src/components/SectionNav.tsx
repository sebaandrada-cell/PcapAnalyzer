import { useEffect, useState } from 'react'
import type { AnalysisResult, Issue } from '../api'
import { severityCounts } from '../issueGuide'
import { jumpToSection, type NavSection } from '../sectionNav'
import { useSettings } from '../settings'
import ExportMenu from './ExportMenu'

interface Props {
  sections: NavSection[]
  issues: Issue[]
  /** Used by the export menu. */
  result: AnalysisResult
  captureFile: File | null
  demo: boolean
}

// Sticky menu with the report sections. The entry of the section on screen is
// marked with aria-current.
export default function SectionNav({ sections, issues, result, captureFile, demo }: Props) {
  const { t } = useSettings()
  const [current, setCurrent] = useState<string | null>(null)
  const counts = severityCounts(issues)
  const targets = sections.map((section) => section.target).join(' ')

  useEffect(() => {
    const ids = targets.split(' ')
    let frame = 0
    const update = () => {
      frame = 0
      // The current section is the lowest one whose top has passed under the
      // menu; at the very bottom of the page it is the last one.
      const atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4
      let best: string | null = null
      let bestTop = -Infinity
      let lowest: string | null = null
      let lowestTop = -Infinity
      for (const id of ids) {
        const element = document.getElementById(id)
        if (!element || element.offsetHeight === 0) continue
        const top = element.getBoundingClientRect().top
        if (top <= 90 && top > bestTop) [best, bestTop] = [id, top]
        if (top > lowestTop) [lowest, lowestTop] = [id, top]
      }
      setCurrent(atBottom ? lowest : best)
    }
    const onScroll = () => {
      if (!frame) frame = window.requestAnimationFrame(update)
    }
    update()
    window.addEventListener('scroll', onScroll, { passive: true })
    window.addEventListener('resize', onScroll)
    return () => {
      window.removeEventListener('scroll', onScroll)
      window.removeEventListener('resize', onScroll)
      if (frame) window.cancelAnimationFrame(frame)
    }
  }, [targets])

  return (
    <nav className="section-nav" aria-label={t('nav.label')}>
      <ul>
        {sections.map(({ key, target }) => {
          const isIssues = key === 'issues'
          return (
            <li key={key}>
              <button
                type="button"
                className={`section-nav-item${current === target ? ' current' : ''}`}
                aria-current={current === target ? 'location' : undefined}
                onClick={() => jumpToSection(target)}
                aria-label={isIssues
                  ? `${t('nav.issues')}: ${t('nav.issuesCount', { n: issues.length, critical: counts.critical })}`
                  : undefined}
              >
                {t(`nav.${key}`)}
                {isIssues && issues.length > 0 && (
                  <span
                    className={`nav-count${counts.critical > 0 ? ' critical' : counts.warning > 0 ? ' warning' : ''}`}
                    aria-hidden="true"
                  >
                    {issues.length}
                  </span>
                )}
              </button>
            </li>
          )
        })}
      </ul>
      <ExportMenu result={result} captureFile={captureFile} demo={demo} />
    </nav>
  )
}
