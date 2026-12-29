import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { AnalysisResult, Issue, Severity, TopTalker } from './api'
import { ASYNC_THRESHOLD_BYTES, analyzePcap, analyzePcapAsync, deleteSession } from './api'
import CaptureProperties from './components/CaptureProperties'
import ComparisonPanel from './components/ComparisonPanel'
import ConversationModal, { type Selection } from './components/ConversationModal'
import DemoBanner from './components/DemoBanner'
import DnsQueries from './components/DnsQueries'
import Fold, { FoldGroup } from './components/Fold'
import DhcpLeases from './components/DhcpLeases'
import NetworkLocation from './components/NetworkLocation'
import ResponseSplit from './components/ResponseSplit'
import HeatmapCard from './components/HeatmapCard'
import ResponseTimes from './components/ResponseTimes'
import RuledOut from './components/RuledOut'
import Header from './components/Header'
import HttpRequests from './components/HttpRequests'
import ServiceResponseTimes from './components/ServiceResponseTimes'
import Waterfall from './components/Waterfall'
import TlsSessions from './components/TlsSessions'
import CaptureQuality from './components/CaptureQuality'
import ExpertInfo from './components/ExpertInfo'
import ConfigReview from './components/ConfigReview'
import FirewallLogs from './components/FirewallLogs'
import FirewallOutput from './components/FirewallOutput'
import TwoPoints from './components/TwoPoints'
import PacketList from './components/PacketList'
import { nameMap } from './packetView'
import IssuesList, { issueStreamId } from './components/IssuesList'
import MetricCards from './components/MetricCards'
import OsiCoverage from './components/OsiCoverage'
import ProtocolBars from './components/ProtocolBars'
import InvestigationPanel from './components/InvestigationPanel'
import SettingsBar from './components/SettingsBar'
import ReportNav from './components/ReportNav'
import { TabPanel } from './components/Tabs'
import TopIssues from './components/TopIssues'
import ContextCard from './components/ContextCard'
import { EMPTY_CONTEXT, momentOf, type CaptureContext } from './captureContext'
import { PRESENTED_TABS, SECTION_TARGET, jumpToSection, reportTabs, validTab, type ReportTab } from './sectionNav'
import TopTalkers from './components/TopTalkers'
import TrafficChart from './components/TrafficChart'
import UploadScreen from './components/UploadScreen'
import TicketText from './components/TicketText'
import CasePanel from './components/CasePanel'
import VerdictCard from './components/VerdictCard'
import NetworkMapCard from './components/NetworkMapCard'
import { issueMarks } from './chartMarks'
import TimelinePanel from './components/TimelinePanel'
import type { LogEntry } from './firewallLogs'
import { entryDepth, entryScroll, entryTab, isReportEntry, pageTitle, reportEntry } from './reportHistory'
import { loadSymptom, saveSymptom, type Symptom } from './symptoms'
import SupabaseAuthGate from './components/SupabaseAuthGate'
import { DEMO_ONLY, loadDemo, useDemoRoute, type DemoData } from './demo'
import { useSettings } from './settings'
import { isSupabaseConfigured } from './supabase'
import CookieNotice from './components/CookieNotice'
import ContactForm from './components/ContactForm'
import CookiePolicy from './components/CookiePolicy'
import PrivacyPolicy from './components/PrivacyPolicy'
import SiteFooter from './components/SiteFooter'
import { useContactRoute, useCookiesRoute, usePrivacyRoute } from './policyRoute'
import { PUBLIC_SITE } from './contactConfig'

// `demo` is only passed by the public demo: the dashboard starts with the
// pre-computed sample analysis and nothing talks to the backend.
function Dashboard({ demo }: { demo?: DemoData }) {
  const { t, lang } = useSettings()
  const [result, setResult] = useState<AnalysisResult | null>(demo?.analysis ?? null)
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selection, setSelection] = useState<Selection | null>(null)
  const [reportText, setReportText] = useState<string | null>(null)
  const [filterRequest, setFilterRequest] = useState<{ text: string; id: number } | null>(null)
  const [reference, setReference] = useState<AnalysisResult | null>(null)
  // The analysed capture, kept for the two-point comparison (point A) and the
  // anonymised export.
  const [captureFile, setCaptureFile] = useState<File | null>(null)
  const [comparing, setComparing] = useState(false)
  const [compareError, setCompareError] = useState<string | null>(null)
  const names = useMemo(() => nameMap(result?.resolved_names), [result])
  const [severityRequest, setSeverityRequest] = useState<{ severity: Severity | null; id: number } | null>(null)
  const [symptom, setSymptomState] = useState<Symptom | null>(loadSymptom)
  const setSymptom = useCallback((next: Symptom | null) => {
    setSymptomState(next)
    saveSymptom(next)
  }, [])
  const [context, setContext] = useState<CaptureContext>(EMPTY_CONTEXT)
  const [logEntries, setLogEntries] = useState<LogEntry[]>([])
  // True while the dashboard shows an analysis opened from a case or baseline.
  const [savedView, setSavedView] = useState(false)
  const [presenting, setPresenting] = useState(false)
  const [highlighted, setHighlighted] = useState<Set<string> | null>(null)
  // False while the upload screen is open over a report that is still in memory
  // (the Back button): Forward, or the notice there, brings the report back.
  const [reportOpen, setReportOpen] = useState(true)
  // A new report starts from scratch instead of inheriting the state of the old one.
  const [reportId, setReportId] = useState(0)
  const sessionRef = useRef<string | null>(null)
  const visible = result !== null && reportOpen
  const presentingNow = presenting && visible
  useEffect(() => {
    document.body.classList.toggle('presenting', presentingNow)
    return () => document.body.classList.remove('presenting')
  }, [presentingNow])

  const captureName = visible ? result.file.name : null
  useEffect(() => {
    document.title = pageTitle(captureName)
    return () => { document.title = pageTitle(null) }
  }, [captureName])

  const [chosenTab, setChosenTab] = useState<string>(() => (demo && entryTab(window.history.state)) || 'summary')
  const tabs = useMemo(() => reportTabs(reference !== null), [reference])
  const tab = validTab(chosenTab, tabs)
  const panels = useRef<HTMLDivElement>(null)

  // The demo opens on its own address (#demo), with the report already there:
  // the entry without a mark is its first tab, not an upload screen.
  const isDemo = Boolean(demo)
  useEffect(() => {
    const onPop = (event: PopStateEvent) => {
      const open = isDemo || isReportEntry(event.state)
      setReportOpen(open)
      setSelection(null)
      if (open) setChosenTab(entryTab(event.state) ?? 'summary')
      // The browser remembers the position after the change of tab, which is
      // that of the tab opened next.
      const top = entryScroll(event.state)
      if (top !== null) window.requestAnimationFrame(() => window.setTimeout(() => window.scrollTo({ top }), 0))
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [isDemo])

  const openReport = useCallback((first: string) => {
    const { state } = window.history
    // After a reload the entry can already be there, without a report behind it.
    if (isReportEntry(state)) window.history.replaceState(reportEntry(first, state.depth), '')
    else if (!isDemo) window.history.pushState(reportEntry(first, 1), '')
    setChosenTab(first)
    setReportOpen(true)
    window.scrollTo({ top: 0 })
  }, [isDemo])

  // Every tab is an entry of the browser history: Back returns to the finding
  // whose packets were being looked at.
  const goToTab = useCallback((next: ReportTab) => {
    const { state } = window.history
    const current = entryTab(state) ?? 'summary'
    if (current !== next) {
      const depth = entryDepth(state)
      window.history.replaceState(reportEntry(current, depth, window.scrollY), '')
      window.history.pushState(reportEntry(next, depth + 1), '')
    }
    setChosenTab(next)
  }, [])

  // From the tab bar: a new tab starts at its beginning, below the fixed bar.
  const chooseTab = useCallback((next: ReportTab) => {
    goToTab(next)
    window.setTimeout(() => {
      if ((panels.current?.getBoundingClientRect().top ?? 0) < 0) panels.current?.scrollIntoView({ block: 'start' })
    }, 0)
  }, [goToTab])

  // What belongs to one report and must not reach the next one.
  const compareRun = useRef(0)
  const clearReport = useCallback(() => {
    compareRun.current += 1
    setComparing(false)
    setSelection(null)
    setReportText(null)
    setFilterRequest(null)
    setReference(null)
    setCompareError(null)
    setLogEntries([])
    setPresenting(false)
    setHighlighted(null)
  }, [])

  // Shows an analysis in place of the previous one, whose session on the server
  // is dropped: nobody can reach it any more.
  const showResult = useCallback((analysis: AnalysisResult, file: File | null) => {
    if (sessionRef.current) deleteSession(sessionRef.current).catch(() => undefined)
    sessionRef.current = analysis.session?.id ?? null
    setResult(analysis)
    setReportId((id) => id + 1)
    setCaptureFile(file)
    setSavedView(file === null)
    clearReport()
    openReport('summary')
  }, [clearReport, openReport])
  const moment = useMemo(() => (result ? momentOf(context, result.summary) : { status: 'unknown' as const }), [context, result])
  const marks = useMemo(() => (result ? issueMarks(result, lang) : []), [result, lang])

  // From the "Problems detected" card: filter the list and take the user there.
  const goToIssues = useCallback((severity: Severity | null) => {
    setSeverityRequest({ severity, id: Date.now() })
    goToTab('issues')
    window.setTimeout(() => jumpToSection(SECTION_TARGET.issues), 0)
  }, [goToTab])

  // Put a display filter in the packet list (from an issue, the expert table or a conversation).
  const showPackets = useCallback((text: string) => {
    setSelection(null)
    setFilterRequest({ text, id: Date.now() })
    goToTab('packets')
    window.setTimeout(() => jumpToSection(SECTION_TARGET.packets), 0)
  }, [goToTab])

  const showComparison = useCallback(() => {
    goToTab('compare')
    window.setTimeout(() => jumpToSection(SECTION_TARGET.compare), 0)
  }, [goToTab])

  const handleFile = useCallback((file: File, decodeAs: string[] = [], tlsKeylog: File | null = null) => {
    setAnalyzing(true)
    setError(null)
    // Large captures go through the async queue instead of blocking /analyze.
    const analyze = file.size > ASYNC_THRESHOLD_BYTES ? analyzePcapAsync : analyzePcap
    analyze(file, decodeAs, tlsKeylog)
      .then((analysis) => showResult(analysis, file))
      .catch((err: Error) => setError(err.message))
      .finally(() => setAnalyzing(false))
  }, [showResult])

  // Reference capture for the comparison: analyzed like any other, but only its
  // summary is kept. Its investigation session is not needed, so it is dropped
  // at once instead of keeping a second capture on the server.
  const decodeAs = result?.decode_as
  const handleCompare = useCallback((file: File) => {
    setComparing(true)
    setCompareError(null)
    const run = compareRun.current
    const analyze = file.size > ASYNC_THRESHOLD_BYTES ? analyzePcapAsync : analyzePcap
    // The reference is dissected with the same Decode As rules, or the two
    // captures would not be comparable.
    analyze(file, decodeAs ?? [])
      .then((analysis) => {
        const sessionId = analysis.session?.id
        if (sessionId) deleteSession(sessionId).catch(() => undefined)
        if (run !== compareRun.current) return // another report is open by now
        // Only the aggregates are compared: the packet rows would just take memory.
        setReference({ ...analysis, session: null, packet_list: { ...analysis.packet_list, rows: [] } })
        showComparison()
      })
      .catch((err: Error) => {
        if (run === compareRun.current) setCompareError(err.message)
      })
      .finally(() => {
        if (run === compareRun.current) setComparing(false)
      })
  }, [decodeAs, showComparison])

  // "Analizar otra captura": drop the server-side session too (best effort).
  // The investigation panel deletes it itself before calling back.
  const resetAll = useCallback((alreadyDeleted = false) => {
    if (sessionRef.current && !alreadyDeleted) deleteSession(sessionRef.current).catch(() => undefined)
    sessionRef.current = null
    setResult(null)
    setCaptureFile(null)
    setSavedView(false)
    setContext(EMPTY_CONTEXT)
    clearReport()
    // Leave the entries of its tabs too, or Back would go through them later.
    if (!isDemo && isReportEntry(window.history.state)) window.history.go(-entryDepth(window.history.state))
  }, [isDemo, clearReport])

  // A saved analysis: no capture file and no session behind it.
  const openSaved = useCallback((analysis: AnalysisResult) => {
    setError(null)
    setContext(EMPTY_CONTEXT)
    showResult({ ...analysis, session: null }, null)
  }, [showResult])

  const compareBaseline = useCallback((baseline: AnalysisResult) => {
    setReference(baseline)
    showComparison()
  }, [showComparison])

  const closeComparison = useCallback(() => {
    setReference(null)
    goToTab('summary')
  }, [goToTab])

  // From the verdict: clear the list filters, then show and mark the finding.
  const showEvidence = useCallback((issue: Issue) => {
    setSeverityRequest({ severity: null, id: Date.now() })
    setHighlighted(new Set([issue.id]))
    goToTab('issues')
    window.setTimeout(() => {
      document.getElementById(`issue-${issue.id}`)?.scrollIntoView({ behavior: 'auto', block: 'center' })
    }, 50)
  }, [goToTab])

  const handleIssueSelect = useCallback((issue: Issue) => {
    const streamId = issueStreamId(issue)
    if (streamId !== null) setSelection({ view: 'conv', streamId })
  }, [])

  const handleTalkerSelect = useCallback((talker: TopTalker) => {
    setSelection({ view: 'host', address: talker.address })
  }, [])

  const upload = visible ? null : (
    <UploadScreen analyzing={analyzing} error={error} onFile={handleFile} symptom={symptom} onSymptom={setSymptom}
      context={context} onContext={setContext}
      onOpenSaved={DEMO_ONLY ? undefined : openSaved}
      openReport={result ? { name: result.file.name, onReturn: () => openReport(tab) } : undefined} />
  )
  if (!result) {
    return (
      <>
        <SettingsBar />
        {upload}
      </>
    )
  }

  const panel = (key: ReportTab, children: ReactNode) => (
    <TabPanel id="report" tab={key} active={presenting ? PRESENTED_TABS.includes(key) : tab === key}>
      {children}
    </TabPanel>
  )

  return (
    <>
      <SettingsBar />
      {upload}
      {/* Hidden, not unmounted: the conversation with the AI and the open panels survive a Back. */}
      <div key={reportId} hidden={!visible}>
      {demo && <DemoBanner />}
      {savedView && <div className="limit-notice" role="status">{t('cases.openedBanner')}</div>}
      <Header
        result={result}
        diagnosis={reportText}
        demo={Boolean(demo)}
        onReset={() => resetAll()}
        onCompare={demo ? undefined : handleCompare}
        comparing={comparing}
        presenting={presenting}
        onTogglePresent={() => setPresenting((value) => !value)}
      />
      <ReportNav tabs={tabs} value={tab} onChange={chooseTab} hidden={presenting} issues={result.issues} result={result}
        captureFile={demo ? null : captureFile} demo={Boolean(demo)} />
      {compareError && !presenting && (
        <div className="upload-error" role="alert">
          {t('compare.failed', { error: compareError })}
        </div>
      )}
      {/* Every panel stays mounted: pasted logs, filters and the conversation
          with the AI survive a change of tab and presentation mode, which shows
          the panels for an audience one after another. */}
      <div ref={panels} className="report-panels">
        {panel('summary', (
          <>
            <div hidden={presenting}><CaptureQuality quality={result.capture_quality} /></div>
            <VerdictCard result={result} symptom={symptom} missed={moment.status === 'missed'} onEvidence={showEvidence} />
            {!presenting && (
              <ContextCard context={context} moment={moment} onChange={setContext} onShowPackets={showPackets}
                span={result.summary.start_time_epoch !== null && result.summary.end_time_epoch !== null
                  ? [result.summary.start_time_epoch, result.summary.end_time_epoch] : null}
                issueTimes={marks.map((mark) => mark.t)} />
            )}
            <MetricCards result={result} onGoToIssues={goToIssues} />
            {result.meta.truncated_sections.length > 0 && !presenting && (
              <div className="limit-notice" role="status">
                {t('limits.notice', {
                  sections: result.meta.truncated_sections.map((section) => t(`limits.${section}`)).join(', '),
                })}
              </div>
            )}
            {!presenting && (
              <TopIssues issues={result.issues} symptom={symptom} onOpen={showEvidence} onOpenAll={() => goToIssues(null)} />
            )}
            <RuledOut checks={result.ruled_out} />
            <FoldGroup flat={presenting} tools={false}>
              <Fold title={t('map.title')}><NetworkMapCard result={result} /></Fold>
              <div hidden={presenting}>
                <Fold title={t('netLocation.title')}><NetworkLocation location={result.network_location} /></Fold>
              </div>
            </FoldGroup>
          </>
        ))}
        {reference && panel('compare', (
          <div id={SECTION_TARGET.compare} className="nav-target" tabIndex={-1}>
            <ComparisonPanel current={result} reference={reference} onClose={closeComparison} />
          </div>
        ))}
        {panel('issues', (
          <div id={SECTION_TARGET.issues} className="nav-target" tabIndex={-1}>
            <IssuesList
              issues={result.issues}
              highlightedIds={highlighted}
              onSelect={handleIssueSelect}
              onShowPackets={showPackets}
              severityRequest={severityRequest}
              captureName={result.file.name}
              symptom={symptom}
              onClearSymptom={() => setSymptom(null)}
              presentation={presenting}
            />
          </div>
        ))}
        {panel('investigation', (
          <InvestigationPanel
            result={result}
            demo={Boolean(demo)}
            demoText={demo?.investigation?.[lang] ?? demo?.diagnosis[lang]}
            onShowPackets={showPackets}
            onSelectPacket={(n) => showPackets(`frame.number == ${n}`)}
            onReportText={setReportText}
            onSessionDeleted={() => resetAll(true)}
          />
        ))}
        {panel('traffic', (
          <>
            <TrafficChart series={result.time_series} duration={result.summary.duration_seconds} marks={marks}
              rows={result.packet_list.rows} rowsComplete={!result.packet_list.truncated}
              sessionId={demo ? null : (result.session?.id ?? null)} onShowPackets={presenting ? undefined : showPackets} />
            <div hidden={presenting}>
              <FoldGroup>
                <Fold title={t('heatmap.title')}><HeatmapCard issues={result.issues} onShowPackets={showPackets} /></Fold>
                <div className="columns">
                  <Fold title={t('protocols.title')} note={result.protocols.length}><ProtocolBars protocols={result.protocols} /></Fold>
                  <Fold title={t('talkers.title')}><TopTalkers result={result} names={names} onSelect={handleTalkerSelect} /></Fold>
                </div>
                <Fold title={t('timeline.title')}>
                  <TimelinePanel result={result} entries={logEntries}
                    onSelectStream={(streamId) => setSelection({ view: 'conv', streamId })} />
                </Fold>
                <Fold title={t('waterfall.title')}><Waterfall data={result.waterfall} onShowPackets={showPackets} /></Fold>
                <Fold title={t('responses.title')}>
                  <ResponseTimes times={result.response_times} duration={result.summary.duration_seconds} onShowPackets={showPackets} />
                </Fold>
                <Fold title={t('netapp.title')}><ResponseSplit rows={result.response_split} /></Fold>
                <Fold title={t('srt.title')}><ServiceResponseTimes rows={result.service_response_times} /></Fold>
              </FoldGroup>
            </div>
          </>
        ))}
        {panel('packets', (
          <>
            <div id={SECTION_TARGET.packets} className="nav-target" tabIndex={-1}>
              <PacketList
                data={result.packet_list}
                streamIds={null}
                queryFilter={null}
                names={names}
                startEpoch={result.summary.start_time_epoch}
                filterRequest={filterRequest}
                sessionId={demo ? null : (result.session?.id ?? null)}
              />
            </div>
            <FoldGroup>
              <Fold title={t('expert.title')} note={result.expert_info?.length}>
                <ExpertInfo
                  entries={result.expert_info ?? []}
                  onShowPacket={(packet) => showPackets(`frame.number == ${packet}`)}
                />
              </Fold>
              <Fold title={t('http.title')} note={result.http_requests.length}><HttpRequests requests={result.http_requests} /></Fold>
              <Fold title={t('dns.title')} note={result.dns_queries.length}><DnsQueries queries={result.dns_queries} /></Fold>
              <Fold title={t('dhcp.title')} note={result.dhcp_leases?.length}><DhcpLeases leases={result.dhcp_leases ?? []} /></Fold>
              <Fold title={t('tls.title')} note={result.tls_sessions.length}><TlsSessions sessions={result.tls_sessions} /></Fold>
              <Fold title={t('capture.title')}><CaptureProperties result={result} /></Fold>
            </FoldGroup>
          </>
        ))}
        {panel('tools', (
          <>
            <Fold title={t('ticket.title')}><TicketText result={result} symptom={symptom} context={context} /></Fold>
            {!demo && <Fold title={t('cases.title')}><CasePanel result={result} onCompareBaseline={compareBaseline} /></Fold>}
            <div className="fw-dashboard">
              <TwoPoints currentFile={demo ? null : captureFile} />
              <FirewallLogs result={result} onSelectStream={(streamId) => setSelection({ view: 'conv', streamId })}
                onEntries={setLogEntries} />
              <FirewallOutput />
              <ConfigReview result={result} />
            </div>
            <OsiCoverage />
          </>
        ))}
      </div>
      <div className="footer-note" hidden={presenting}>
        {t('footer.note', { version: result.meta.engine_version })}
      </div>
      {selection && (
        <ConversationModal
          result={result}
          selection={selection}
          onNavigate={setSelection}
          onClose={() => setSelection(null)}
          onShowPackets={showPackets}
        />
      )}
      </div>
    </>
  )
}

// Fetches the pre-computed sample analysis, then shows it in the normal dashboard.
function DemoView() {
  const { t } = useSettings()
  const [data, setData] = useState<DemoData | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    loadDemo()
      .then((loaded) => active && setData(loaded))
      .catch(() => active && setFailed(true))
    return () => {
      active = false
    }
  }, [])

  if (data) return <Dashboard demo={data} />
  return (
    <>
      <SettingsBar />
      <div className="upload-wrap">
        <p className={failed ? 'upload-error' : 'sub'}>{t(failed ? 'demo.error' : 'demo.loading')}</p>
        {failed && !DEMO_ONLY && (
          <a className="demo-signin" href="#">
            {t('demo.back')}
          </a>
        )}
      </div>
    </>
  )
}

function Routes() {
  const demoRoute = useDemoRoute()
  if (DEMO_ONLY) return <DemoView />
  if (!isSupabaseConfigured) return <Dashboard />
  // The demo only exists in the hosted build (Supabase configured): the
  // self-hosted download keeps its single token-protected dashboard.
  if (demoRoute) return <DemoView />
  return (
    <SupabaseAuthGate>
      <Dashboard />
    </SupabaseAuthGate>
  )
}

export default function App() {
  const cookiesRoute = useCookiesRoute()
  const contactRoute = useContactRoute()
  const privacyRoute = usePrivacyRoute() && PUBLIC_SITE
  return (
    <>
      {cookiesRoute || contactRoute || privacyRoute ? (
        <>
          <SettingsBar />
          {cookiesRoute ? <CookiePolicy /> : privacyRoute ? <PrivacyPolicy /> : <ContactForm />}
        </>
      ) : (
        <Routes />
      )}
      <SiteFooter />
      <CookieNotice />
    </>
  )
}
