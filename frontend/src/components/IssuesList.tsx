import { useEffect, useRef, useState, type MouseEvent } from 'react'
import type { Issue, Severity } from '../api'
import { issueFilter } from '../issueFilter'
import { framesText } from '../ticketText'
import {
  GUIDE_STEPS,
  SEVERITIES,
  categoryCounts,
  evidenceRows,
  filterIssues,
  issueCategory,
  issueGuide,
  severityCounts,
  type Category,
} from '../issueGuide'
import { NEXT_STEP_KEYS } from '../nextSteps'
import { useSettings } from '../settings'
import IssueCommands from './IssueCommands'
import { directMatches, sortForSymptom, symptomRelevance, type Symptom } from '../symptoms'
import { downloadPng, downloadText, NO_EXPORT_CLASS } from '../exportDom'
import { exportFileName, issuesToCsv } from '../exportData'

interface Props {
  issues: Issue[]
  highlightedIds?: Set<string> | null
  onSelect: (issue: Issue) => void
  /** Show the packets of an issue in the packet list using this display filter. */
  onShowPackets?: (filter: string) => void
  /** Set from outside (the metric card) to show one severity; `id` makes each request new. */
  severityRequest?: { severity: Severity | null; id: number } | null
  /** Capture file name, used to name exported files. */
  captureName?: string
  /** Symptom picked on the upload screen: the list is ordered by it. */
  symptom?: Symptom | null
  onClearSymptom?: () => void
  /** Presentation mode: plain-language view only, no technical data or commands. */
  presentation?: boolean
}

type View = 'guided' | 'expert'
const VIEW_KEY = 'pcap.issueView'

function initialView(): View {
  try {
    return localStorage.getItem(VIEW_KEY) === 'expert' ? 'expert' : 'guided'
  } catch {
    return 'guided'
  }
}

/** Issues carrying a TCP stream_id support drill-down to the conversation. */
export function issueStreamId(issue: Issue): number | null {
  const value = issue.evidence['stream_id'] ?? issue.evidence['tcp_stream']
  return typeof value === 'number' ? value : null
}

export default function IssuesList({ issues, highlightedIds, onSelect, onShowPackets, severityRequest, captureName = 'capture', symptom = null, onClearSymptom, presentation = false }: Props) {
  const { t, lang } = useSettings()
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [severity, setSeverity] = useState<Severity | null>(null)
  const [category, setCategory] = useState<Category | null>(null)
  const [chosenView, setView] = useState<View>(initialView)
  const view: View = presentation ? 'guided' : chosenView
  const card = useRef<HTMLDivElement>(null)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)

  useEffect(() => {
    if (!severityRequest) return
    setSeverity(severityRequest.severity)
    setCategory(null)
  }, [severityRequest])

  const chooseView = (next: View) => {
    setView(next)
    try {
      localStorage.setItem(VIEW_KEY, next)
    } catch {
      /* storage blocked: the choice lasts for this page only */
    }
  }

  const copyFilter = async (id: string, filter: string) => {
    try {
      await navigator.clipboard.writeText(filter)
      setCopiedId(id)
      window.setTimeout(() => setCopiedId((current) => (current === id ? null : current)), 1500)
    } catch {
      /* clipboard blocked: nothing to do */
    }
  }

  // The CSV and the image follow the filters on screen, like the rest of the list.
  const exportCsv = () => {
    downloadText(issuesToCsv(shown, t, lang), exportFileName(t('issues.title'), captureName, 'csv'))
  }
  const exportPng = () => {
    if (!card.current) return
    setExporting(true)
    setExportError(null)
    downloadPng(card.current, exportFileName(t('issues.title'), captureName, 'png'))
      .catch((err: Error) => setExportError(t('exportMenu.failed', { error: err.message })))
      .finally(() => setExporting(false))
  }

  const counts = severityCounts(issues)
  const families = categoryCounts(issues)
  const filteredIssues = filterIssues(issues, { severity, category })
  const shown = symptom ? sortForSymptom(filteredIssues, symptom) : filteredIssues
  // Only the first finding starts with its guide open; with all of them open the
  // list was several screens long and could not be scanned. Taken before the
  // filters, so filtering does not close what the reader opened.
  const firstId = (symptom ? sortForSymptom(issues, symptom) : issues)[0]?.id
  const filtered = severity !== null || category !== null

  // A click on the row opens the conversation, unless it landed on a control inside it.
  const rowClick = (issue: Issue) => (event: MouseEvent<HTMLElement>) => {
    if ((event.target as HTMLElement).closest('button, a, details, input, select')) return
    onSelect(issue)
  }

  return (
    <div className="card issues-card" ref={card}>
      <div className="issues-head">
        <h2 className="card-title">{t('issues.title')}</h2>
        {issues.length > 0 && (
          <div className="issues-head-tools">
          {!presentation && (<>
          <span className={`export-quick ${NO_EXPORT_CLASS}`}>
            <button type="button" className="chip small" onClick={exportCsv} title={t('exportMenu.issuesHint')}
              aria-label={t('exportMenu.csvOf', { section: t('issues.title') })}>
              CSV
            </button>
            <button type="button" className="chip small" onClick={exportPng} disabled={exporting}
              aria-label={t('exportMenu.pngOf', { section: t('issues.title') })}>
              {exporting ? t('exportMenu.working') : 'PNG'}
            </button>
          </span>
          <div className={`segmented ${NO_EXPORT_CLASS}`} role="group" aria-label={t('issues.view')}>
            {(['guided', 'expert'] as const).map((option) => (
              <button
                key={option}
                type="button"
                className={view === option ? 'active' : undefined}
                aria-pressed={view === option}
                onClick={() => chooseView(option)}
              >
                {t(option === 'guided' ? 'issues.viewGuided' : 'issues.viewExpert')}
              </button>
            ))}
          </div>
          </>)}
          </div>
        )}
      </div>
      {exportError && <p className="export-error" role="alert">{exportError}</p>}
      {issues.length === 0 && <p style={{ color: 'var(--ink-secondary)' }}>{t('issues.none')}</p>}
      {issues.length > 0 && (
        <>
          <p className="card-sub">{t(view === 'guided' ? 'issues.viewGuidedHint' : 'issues.viewExpertHint')}</p>
          <div className="issue-filters">
            <div className="proto-chips" role="group" aria-label={t('issues.filterLabel')}>
              <button
                type="button"
                className={`chip${severity === null ? ' active' : ''}`}
                aria-pressed={severity === null}
                onClick={() => setSeverity(null)}
              >
                {t('issues.all')} · {issues.length}
              </button>
              {SEVERITIES.filter((level) => counts[level] > 0).map((level) => (
                <button
                  key={level}
                  type="button"
                  className={`chip sev-${level}${severity === level ? ' active' : ''}`}
                  aria-pressed={severity === level}
                  onClick={() => setSeverity(severity === level ? null : level)}
                >
                  {t(`issues.${level}`)} · {counts[level]}
                </button>
              ))}
            </div>
            {families.length > 1 && (
              <div className="proto-chips" role="group" aria-label={t('issues.categoryLabel')}>
                <button
                  type="button"
                  className={`chip${category === null ? ' active' : ''}`}
                  aria-pressed={category === null}
                  onClick={() => setCategory(null)}
                >
                  {t('issues.allFamilies')}
                </button>
                {families.map(([family, count]) => (
                  <button
                    key={family}
                    type="button"
                    className={`chip${category === family ? ' active' : ''}`}
                    aria-pressed={category === family}
                    onClick={() => setCategory(category === family ? null : family)}
                  >
                    {t(`issues.category.${family}`)} · {count}
                  </button>
                ))}
              </div>
            )}
          </div>
          <p className="issue-count" role="status" aria-live="polite">
            {t('issues.showing', { shown: shown.length, total: issues.length })}
            {filtered && (
              <button
                type="button"
                className="link"
                onClick={() => {
                  setSeverity(null)
                  setCategory(null)
                }}
              >
                {t('issues.clearFilters')}
              </button>
            )}
          </p>
          {symptom && (
            <p className="symptom-sorted" role="status">
              {t('symptoms.sorted', { symptom: t(`symptoms.${symptom}.label`) })}
              {onClearSymptom && (
                <button type="button" className="link" onClick={onClearSymptom}>
                  {t('symptoms.unsort')}
                </button>
              )}
              {directMatches(issues, symptom) === 0 && (
                <span className="symptom-none">{t('symptoms.noDirect', { symptom: t(`symptoms.${symptom}.label`) })}</span>
              )}
            </p>
          )}
          {shown.length === 0 && <p style={{ color: 'var(--ink-secondary)' }}>{t('issues.noMatch')}</p>}
        </>
      )}
      {shown.map((issue) => {
        const clickable = issueStreamId(issue) !== null
        const highlighted = highlightedIds?.has(issue.id) ?? false
        // The packet list understands a small set of fields; the filter to take
        // to Wireshark is the one the analysis already counted, when there is one.
        const filter = issueFilter(issue)
        const wiresharkFilter = issue.proof?.filter ?? filter
        const guide = issueGuide(issue.type)
        const family = issueCategory(issue.type)
        const rows = evidenceRows(issue.evidence)
        return (
          <article
            key={issue.id}
            id={`issue-${issue.id}`}
            className={`issue${clickable ? ' clickable' : ''}${highlighted ? ' highlighted' : ''}`}
            title={clickable ? t('issues.viewConv') : undefined}
            onClick={clickable ? rowClick(issue) : undefined}
          >
            <span className={`badge ${issue.severity}`}>{t(`issues.${issue.severity}`)}</span>
            <div className="issue-body">
              <h3 className="title">{(lang === 'en' && issue.title_en) || issue.title}</h3>
              <div className="detail">
                <span className="issue-family">{t(`issues.category.${family}`)}</span>
                {symptom && symptomRelevance(symptom, issue.type) === 2 && (
                  <span className="issue-family symptom-match">{t('symptoms.match')}</span>
                )}
                {(lang === 'en' && issue.detail_en) || issue.detail}
              </div>
              <div className="issue-actions">
                {filter && onShowPackets && (
                  <button type="button" className="chip small" onClick={() => onShowPackets(filter)} title={filter}>
                    {t('issues.showPackets')}
                  </button>
                )}
                {wiresharkFilter && (
                  <button type="button" className="chip small" onClick={() => copyFilter(issue.id, wiresharkFilter)} title={wiresharkFilter}>
                    {copiedId === issue.id ? t('issues.copied') : t('issues.copyFilter')}
                  </button>
                )}
                {clickable && (
                  <button type="button" className="chip small" onClick={() => onSelect(issue)}>
                    {t('issues.viewConv')}
                  </button>
                )}
              </div>
              <details className="issue-more" key={`steps-${view}`} open={view === 'guided' && (presentation || highlighted || issue.id === firstId)}>
                <summary>{t('issues.stepsTitle')}</summary>
                <dl className="issue-next">
                  <div>
                    <dt>{t('issues.next.suspicion')}</dt>
                    <dd>{t(`issueGuide.${guide}.why`)}</dd>
                  </div>
                  {NEXT_STEP_KEYS.map((key) => (
                    <div key={key} className={`next-${key}`}>
                      <dt>{t(`issues.next.${key}`)}</dt>
                      <dd>{t(`nextStep.${guide}.${key}`)}</dd>
                    </div>
                  ))}
                </dl>
                <details className="issue-more-steps">
                <summary>{t('issues.moreSteps')}</summary>
                <ol className="issue-steps">
                  {Array.from({ length: GUIDE_STEPS }, (_, index) => (
                    <li key={index}>{t(`issueGuide.${guide}.steps.${index + 1}`)}</li>
                  ))}
                </ol>
                </details>
                <p className="issue-owner">
                  <strong>{t('issues.ownerTitle')}:</strong> {t(`issueGuide.${guide}.owner`)}
                </p>
              </details>
              {!presentation && <IssueCommands issue={issue} open={false} />}
              {!presentation && <details className="issue-more" key={`tech-${view}`} open={view === 'expert'}>
                <summary>{t('issues.technicalTitle')}</summary>
                <dl className="evidence-grid mono">
                  <div className="evidence-row">
                    <dt>{t('issues.typeTitle')}</dt>
                    <dd>{issue.type}</dd>
                  </div>
                  {issue.conversation && (
                    <div className="evidence-row">
                      <dt>{t('issues.conversationTitle')}</dt>
                      <dd>{issue.conversation}</dd>
                    </div>
                  )}
                  <div className="evidence-row">
                    <dt>{t('issues.filterTitle')}</dt>
                    <dd>{wiresharkFilter ?? <span className="muted">{t('issues.noFilter')}</span>}</dd>
                  </div>
                  {issue.proof && (
                    <>
                      <div className="evidence-row">
                        <dt>{t('issues.proofTitle')}</dt>
                        <dd>{framesText(issue.proof, t)}</dd>
                      </div>
                      {issue.proof.command && (
                        <div className="evidence-row">
                          <dt>{t('issues.commandTitle')}</dt>
                          <dd>{issue.proof.command}</dd>
                        </div>
                      )}
                    </>
                  )}
                  {rows.map((row) => (
                    <div className="evidence-row" key={row.key}>
                      <dt>{row.key}</dt>
                      <dd>{row.value}</dd>
                    </div>
                  ))}
                </dl>
              </details>}
            </div>
          </article>
        )
      })}
    </div>
  )
}
