import { useEffect, useRef, useState, type MouseEvent } from 'react'
import type { Issue, Severity } from '../api'
import { issueFilter } from '../issueFilter'
import { framesText } from '../ticketText'
import {
  GUIDE_STEPS,
  SEVERITIES,
  categoryCounts,
  commonTitle,
  evidenceRows,
  filterIssues,
  groupIssues,
  issueCategory,
  issueGuide,
  severityCounts,
  type Category,
  type IssueGroup,
} from '../issueGuide'
import { NEXT_STEP_KEYS } from '../nextSteps'
import { useSettings } from '../settings'
import { ALL_CLOSED, ALL_OPEN, isOpen, opened, toggled } from '../uiStyle'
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
/** Cases a group shows before the "show the rest" button. */
const CASES_SHOWN = 3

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
  const { t, lang, uiStyle } = useSettings()
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [severity, setSeverity] = useState<Severity | null>(null)
  const [category, setCategory] = useState<Category | null>(null)
  const [chosenView, setView] = useState<View>(initialView)
  const view: View = presentation ? 'guided' : chosenView
  /** Groups the reader asked to see whole, by issue type. */
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  // Minimalist look: one line per type of finding, opened one at a time.
  const minimal = uiStyle === 'minimal' && !presentation
  const [rows, setRows] = useState(ALL_CLOSED)
  const card = useRef<HTMLDivElement>(null)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)

  useEffect(() => {
    if (!severityRequest) return
    setSeverity(severityRequest.severity)
    setCategory(null)
  }, [severityRequest])

  // Whoever comes from the verdict or the summary finds that one open.
  useEffect(() => {
    if (!highlightedIds?.size) return
    const types = issues.filter((issue) => highlightedIds.has(issue.id)).map((issue) => issue.type)
    setRows((state) => opened(state, types))
  }, [highlightedIds, issues])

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
  const groups = groupIssues(shown)
  // Only the first group starts with its guide open; with all of them open the
  // list was several screens long and could not be scanned. Taken before the
  // filters, so filtering does not close what the reader opened.
  const firstType = (symptom ? sortForSymptom(issues, symptom) : filterIssues(issues, { severity: null, category: null }))[0]?.type
  const filtered = severity !== null || category !== null

  // A click on the row opens the conversation, unless it landed on a control inside it.
  const rowClick = (issue: Issue) => (event: MouseEvent<HTMLElement>) => {
    if ((event.target as HTMLElement).closest('button, a, details, input, select')) return
    onSelect(issue)
  }

  const titleOf = (issue: Issue) => (lang === 'en' && issue.title_en) || issue.title
  const detailOf = (issue: Issue) => (lang === 'en' && issue.detail_en) || issue.detail

  const renderActions = (issue: Issue) => {
    // The packet list understands a small set of fields; the filter to take
    // to Wireshark is the one the analysis already counted, when there is one.
    const filter = issueFilter(issue)
    const wiresharkFilter = issue.proof?.filter ?? filter
    const clickable = issueStreamId(issue) !== null
    return (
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
    )
  }

  const renderGuide = (type: string, marked: boolean) => {
    const guide = issueGuide(type)
    return (
      <details className="issue-more" key={`steps-${view}`} open={view === 'guided' && (presentation || minimal || marked || type === firstType)}>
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
    )
  }

  // Commands and evidence belong to one finding: their values are its own.
  const renderTechnical = (issue: Issue) => {
    const wiresharkFilter = issue.proof?.filter ?? issueFilter(issue)
    const rows = evidenceRows(issue.evidence)
    return (
      <>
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
      </>
    )
  }

  const renderTags = (type: string) => (
    <>
      <span className="issue-family">{t(`issues.category.${issueCategory(type)}`)}</span>
      {symptom && symptomRelevance(symptom, type) === 2 && (
        <span className="issue-family symptom-match">{t('symptoms.match')}</span>
      )}
    </>
  )

  const bodyId = (type: string) => `issue-body-${type}`
  const renderTitle = (type: string, title: string, cases: number) => (
    <h3 className="title">
      {minimal ? (
        <button type="button" className="issue-toggle" aria-expanded={isOpen(rows, type)} aria-controls={bodyId(type)}
          onClick={() => setRows((state) => toggled(state, type))}>
          <span>{title}</span>
          <span className="fold-note">
            {t(`issues.category.${issueCategory(type)}`)}
            {cases > 1 && ` · ${t('issues.cases', { n: cases })}`}
          </span>
        </button>
      ) : title}
    </h3>
  )
  const closed = (type: string) => minimal && !isOpen(rows, type)

  const renderSingle = (issue: Issue) => {
    // In the minimalist look the row opens and closes; its button opens the conversation.
    const clickable = !minimal && issueStreamId(issue) !== null
    const marked = highlightedIds?.has(issue.id) ?? false
    return (
      <article
        key={issue.type}
        id={`issue-${issue.id}`}
        className={`issue${clickable ? ' clickable' : ''}${marked ? ' highlighted' : ''}`}
        title={clickable ? t('issues.viewConv') : undefined}
        onClick={clickable ? rowClick(issue) : undefined}
      >
        <span className={`badge ${issue.severity}`}>{t(`issues.${issue.severity}`)}</span>
        <div className="issue-body">
          {renderTitle(issue.type, titleOf(issue), 1)}
          <div id={bodyId(issue.type)} hidden={closed(issue.type)}>
            <div className="detail">
              {renderTags(issue.type)}
              {detailOf(issue)}
            </div>
            {renderActions(issue)}
            {renderGuide(issue.type, marked)}
            {renderTechnical(issue)}
          </div>
        </div>
      </article>
    )
  }

  const renderCase = (issue: Issue, groupTitle: string, mixed: boolean) => {
    const clickable = issueStreamId(issue) !== null
    const marked = highlightedIds?.has(issue.id) ?? false
    const title = titleOf(issue)
    return (
      <li
        key={issue.id}
        id={`issue-${issue.id}`}
        className={`issue-case${clickable ? ' clickable' : ''}${marked ? ' highlighted' : ''}`}
        title={clickable ? t('issues.viewConv') : undefined}
        onClick={clickable ? rowClick(issue) : undefined}
      >
        {(mixed || title !== groupTitle) && (
          <h4 className="case-title">
            {mixed && <span className={`badge ${issue.severity}`}>{t(`issues.${issue.severity}`)}</span>}
            {title !== groupTitle && title}
          </h4>
        )}
        <div className="detail">{detailOf(issue)}</div>
        {renderActions(issue)}
        {renderTechnical(issue)}
      </li>
    )
  }

  // One guide for the whole group, then each case with its own figures.
  const renderGroup = (group: IssueGroup) => {
    const title = commonTitle(group.issues.map(titleOf)) ?? titleOf(group.issues[0])
    const mixed = group.issues.some((issue) => issue.severity !== group.severity)
    const marked = group.issues.some((issue) => highlightedIds?.has(issue.id))
    // The marked finding may be behind the button; a button for one case is not worth it.
    const foldable = group.issues.length > CASES_SHOWN + 1
    const hiddenMark = group.issues.slice(CASES_SHOWN).some((issue) => highlightedIds?.has(issue.id))
    const whole = !foldable || expanded.has(group.type) || hiddenMark
    const visible = whole ? group.issues : group.issues.slice(0, CASES_SHOWN)
    return (
      <article key={group.type} className="issue issue-group">
        <span className={`badge ${group.severity}`}>{t(`issues.${group.severity}`)}</span>
        <div className="issue-body">
          {renderTitle(group.type, title, group.issues.length)}
          <div id={bodyId(group.type)} hidden={closed(group.type)}>
            <div className="detail">
              {renderTags(group.type)}
              <span className="case-count">{t('issues.cases', { n: group.issues.length })}</span>
            </div>
            {renderGuide(group.type, marked)}
            <ul className="issue-cases">
              {visible.map((issue) => renderCase(issue, title, mixed))}
            </ul>
            {foldable && !hiddenMark && (
              <button
                type="button"
                className={`chip small ${NO_EXPORT_CLASS}`}
                aria-expanded={whole}
                onClick={() => setExpanded((current) => {
                  const next = new Set(current)
                  if (!next.delete(group.type)) next.add(group.type)
                  return next
                })}
              >
                {whole ? t('issues.fewerCases') : t('issues.moreCases', { n: group.issues.length - CASES_SHOWN })}
              </button>
            )}
          </div>
        </div>
      </article>
    )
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
            {groups.length < shown.length && `, ${t('issues.inGroups', { n: groups.length })}`}
            {minimal && groups.length > 1 && (
              <button type="button" className={`link ${NO_EXPORT_CLASS}`} onClick={() => setRows(rows.all ? ALL_CLOSED : ALL_OPEN)}>
                {t(rows.all ? 'fold.closeAll' : 'fold.openAll')}
              </button>
            )}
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
      {groups.map((group) => (group.issues.length === 1 ? renderSingle(group.issues[0]) : renderGroup(group)))}
    </div>
  )
}
