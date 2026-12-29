import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { API_BASE } from '../api'
import { API_TOKEN_INPUT_ID } from './apiTokenField'
import { useSettings } from '../settings'
import CaptureGuide from './CaptureGuide'
import Fold from './Fold'
import DecodeAsRules from './DecodeAsRules'
import FirewallLogs from './FirewallLogs'
import ConfigReview from './ConfigReview'
import FirewallOutput from './FirewallOutput'
import TlsKeylogPicker from './TlsKeylogPicker'
import SymptomPicker from './SymptomPicker'
import ContextQuestions from './ContextQuestions'
import SavedCases from './SavedCases'
import UpdateNotice from './UpdateNotice'
import { DEMO_ONLY } from '../demo'
import { isSupabaseConfigured } from '../supabase'
import Tabs, { TabPanel, type TabItem } from './Tabs'
import { storageAvailable } from '../cases'
import type { AnalysisResult } from '../api'
import { answered, type CaptureContext } from '../captureContext'
import type { Symptom } from '../symptoms'
import { collectRules, EMPTY_DRAFT, type DecodeRuleDraft } from '../decodeAs'

type UploadTab = 'capture' | 'firewall' | 'cases'

interface HealthTshark {
  available: boolean
  install_hint: string | null
}

interface HealthResponse {
  tshark?: HealthTshark
  max_upload_mb?: number
  auth?: { enabled: boolean; mode?: string }
}

interface Props {
  analyzing: boolean
  error: string | null
  onFile: (file: File, decodeAs: string[], tlsKeylog: File | null) => void
  symptom?: Symptom | null
  onSymptom?: (symptom: Symptom | null) => void
  context: CaptureContext
  onContext: (context: CaptureContext) => void
  /** Open an analysis saved in a case or as a baseline. */
  onOpenSaved?: (analysis: AnalysisResult) => void
  /** The report left with the Back button, still in memory. */
  openReport?: { name: string; onReturn: () => void }
}

export default function UploadScreen({ analyzing, error, onFile, symptom = null, onSymptom, context, onContext, onOpenSaved, openReport }: Props) {
  const { t, apiToken } = useSettings()
  const inputRef = useRef<HTMLInputElement>(null)
  const [drag, setDrag] = useState(false)
  const [tsharkHint, setTsharkHint] = useState<string | null>(null)
  const [authHint, setAuthHint] = useState(false)
  const [tokenMode, setTokenMode] = useState(false)
  const [tokenAsked, setTokenAsked] = useState(false)
  const [maxUploadMB, setMaxUploadMB] = useState(200)
  const [drafts, setDrafts] = useState<DecodeRuleDraft[]>([{ ...EMPTY_DRAFT }])
  const { rules, problems } = useMemo(() => collectRules(drafts), [drafts])
  const [keylog, setKeylog] = useState<File | null>(null)
  const [tab, setTab] = useState<UploadTab>('capture')
  const [guideOpen, setGuideOpen] = useState(false)
  const activeOptions = rules.length + (keylog ? 1 : 0)
  const tabs: TabItem<UploadTab>[] = [
    { key: 'capture', label: t('upload.tabCapture') },
    { key: 'firewall', label: t('upload.tabFirewall') },
    ...(onOpenSaved && storageAvailable() ? [{ key: 'cases' as const, label: t('upload.tabCases') }] : []),
  ]

  useEffect(() => {
    fetch(`${API_BASE}/health`)
      .then((response) => {
        if (!response.ok) throw new Error(`Backend health check returned ${response.status}`)
        return response
      })
      .then((r) => r.json())
      .then((h: HealthResponse) => {
        if (h.tshark && !h.tshark.available) setTsharkHint(h.tshark.install_hint)
        if (h.max_upload_mb) setMaxUploadMB(h.max_upload_mb)
        setAuthHint(h.auth?.enabled === false)
        setTokenMode(h.auth?.enabled === true && h.auth.mode === 'token')
      })
      .catch(() => {
        setTsharkHint(t('upload.backendError'))
      })
  }, [t])

  // Without the token every request is refused: say where to find it before
  // uploading anything, and take the user to the field.
  const submit = useCallback((file: File) => {
    if (tokenMode && !apiToken) {
      setTokenAsked(true)
      document.getElementById(API_TOKEN_INPUT_ID)?.focus()
      return
    }
    onFile(file, rules, keylog)
  }, [tokenMode, apiToken, onFile, rules, keylog])

  const handleDrop = useCallback(
    (event: React.DragEvent) => {
      event.preventDefault()
      setDrag(false)
      const file = event.dataTransfer.files[0]
      if (file && !analyzing) submit(file)
    },
    [analyzing, submit],
  )

  // The capture made from a pasted sniffer output: its progress and its errors
  // are on the capture tab.
  const analyzeSniffer = (file: File) => {
    setTab('capture')
    submit(file)
  }

  const loadSample = useCallback(async () => {
    const response = await fetch('/sample.pcap')
    const blob = await response.blob()
    submit(new File([blob], 'sample.pcap', { type: 'application/octet-stream' }))
  }, [submit])

  return (
    <div className="upload-wrap">
      <h1>PcapAnalyzer</h1>
      <p className="sub">{t('upload.subtitle')}</p>

      {!DEMO_ONLY && !isSupabaseConfigured && <UpdateNotice />}
      {openReport && (
        <div className="report-open" role="status">
          <span>{t('upload.reportOpen', { name: openReport.name })}</span>
          <button type="button" onClick={openReport.onReturn}>{t('upload.reportReturn')}</button>
        </div>
      )}

      <Tabs id="upload" label={t('upload.tabsLabel')} value={tab} onChange={setTab} tabs={tabs} />

      <TabPanel id="upload" tab="capture" active={tab === 'capture'}>
      <div
        className={`dropzone${drag ? ' drag' : ''}`}
        onClick={() => inputRef.current?.click()}
        onDragOver={(event) => {
          event.preventDefault()
          setDrag(true)
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={handleDrop}
        aria-disabled={analyzing}
      >
        <div className="big" role="status">{analyzing ? t('upload.analyzing') : t('upload.drop')}</div>
        {analyzing ? (
          <>
            <progress className="upload-progress" aria-label={t('upload.analyzing')} />
            <div className="hint">{t('upload.analyzingHint')}</div>
          </>
        ) : (
          <>
            {/* The click bubbles up to the drop zone, which opens the picker: this
                button is what makes choosing a file possible with the keyboard. */}
            <button type="button" className="primary dropzone-button">{t('upload.choose')}</button>
            <div className="hint">{t('upload.hint', { max: maxUploadMB })}</div>
          </>
        )}
        <input
          ref={inputRef}
          type="file"
          accept=".pcap,.pcapng,.cap,.gz,.zst"
          disabled={analyzing}
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            if (file) submit(file)
            event.target.value = ''
          }}
        />
      </div>

      <div className="upload-actions">
        <button onClick={loadSample} disabled={analyzing}>
          {t('upload.sample')}
        </button>
        <button type="button" aria-expanded={guideOpen} aria-controls="capture-guide"
          onClick={() => setGuideOpen((open) => !open)}>
          {t('upload.howToCapture')}
        </button>
      </div>

      <CaptureGuide id="capture-guide" open={guideOpen} />

      {tokenAsked && !apiToken && (
        <div className="upload-error" role="alert">{t('upload.tokenNeeded')}</div>
      )}
      {error && <div className="upload-error" role="alert">{error}</div>}
      {tsharkHint && <div className="tshark-warn">{tsharkHint}</div>}
      {authHint && <div className="upload-error">{t('upload.authNotConfigured')}</div>}

      {onSymptom && (
        <Fold title={t('symptoms.title')} note={symptom ? t(`symptoms.${symptom}.label`) : undefined}>
          <SymptomPicker symptom={symptom} disabled={analyzing} onChange={onSymptom} />
        </Fold>
      )}

      <details className="capture-guide">
        <summary>
          {answered(context) > 0 ? t('upload.contextActive', { count: answered(context) }) : t('upload.context')}
        </summary>
        <ContextQuestions id="upload-context" context={context} disabled={analyzing} onChange={onContext} />
      </details>

      <details className="capture-guide" open={activeOptions > 0 || undefined}>
        <summary>
          {activeOptions > 0 ? t('upload.advancedActive', { count: activeOptions }) : t('upload.advanced')}
        </summary>
        <TlsKeylogPicker keylog={keylog} disabled={analyzing} onChange={setKeylog} />
        <DecodeAsRules drafts={drafts} problems={problems} disabled={analyzing} onChange={setDrafts} />
      </details>
      </TabPanel>

      <TabPanel id="upload" tab="firewall" active={tab === 'firewall'}>
        <p className="upload-tab-intro">{t('upload.firewallIntro')}</p>
        <FirewallOutput onAnalyze={analyzing ? undefined : analyzeSniffer} />
        <FirewallLogs />
        <ConfigReview />
      </TabPanel>

      {onOpenSaved && (
        <TabPanel id="upload" tab="cases" active={tab === 'cases'}>
          <SavedCases onOpen={onOpenSaved} />
        </TabPanel>
      )}
    </div>
  )
}
