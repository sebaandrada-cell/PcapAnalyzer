import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { API_BASE } from '../api'
import { useSettings } from '../settings'
import CaptureGuide from './CaptureGuide'
import DecodeAsRules from './DecodeAsRules'
import FirewallLogs from './FirewallLogs'
import ConfigReview from './ConfigReview'
import FirewallOutput from './FirewallOutput'
import TlsKeylogPicker from './TlsKeylogPicker'
import SymptomPicker from './SymptomPicker'
import SavedCases from './SavedCases'
import type { AnalysisResult } from '../api'
import type { Symptom } from '../symptoms'
import { collectRules, EMPTY_DRAFT, type DecodeRuleDraft } from '../decodeAs'

interface HealthTshark {
  available: boolean
  install_hint: string | null
}

interface HealthResponse {
  tshark?: HealthTshark
  max_upload_mb?: number
  auth?: { enabled: boolean }
}

interface Props {
  analyzing: boolean
  error: string | null
  onFile: (file: File, decodeAs: string[], tlsKeylog: File | null) => void
  symptom?: Symptom | null
  onSymptom?: (symptom: Symptom | null) => void
  /** Open an analysis saved in a case or as a baseline. */
  onOpenSaved?: (analysis: AnalysisResult) => void
}

export default function UploadScreen({ analyzing, error, onFile, symptom = null, onSymptom, onOpenSaved }: Props) {
  const { t } = useSettings()
  const inputRef = useRef<HTMLInputElement>(null)
  const [drag, setDrag] = useState(false)
  const [tsharkHint, setTsharkHint] = useState<string | null>(null)
  const [authHint, setAuthHint] = useState(false)
  const [maxUploadMB, setMaxUploadMB] = useState(200)
  const [drafts, setDrafts] = useState<DecodeRuleDraft[]>([{ ...EMPTY_DRAFT }])
  const { rules, problems } = useMemo(() => collectRules(drafts), [drafts])
  const [keylog, setKeylog] = useState<File | null>(null)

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
      })
      .catch(() => {
        setTsharkHint(t('upload.backendError'))
      })
  }, [t])

  const handleDrop = useCallback(
    (event: React.DragEvent) => {
      event.preventDefault()
      setDrag(false)
      const file = event.dataTransfer.files[0]
      if (file && !analyzing) onFile(file, rules, keylog)
    },
    [analyzing, onFile, rules, keylog],
  )

  const loadSample = useCallback(async () => {
    const response = await fetch('/sample.pcap')
    const blob = await response.blob()
    onFile(new File([blob], 'sample.pcap', { type: 'application/octet-stream' }), rules, keylog)
  }, [onFile, rules, keylog])

  return (
    <div className="upload-wrap">
      <h1>PcapAnalyzer</h1>
      <p className="sub">{t('upload.subtitle')}</p>

      {onSymptom && <SymptomPicker symptom={symptom} disabled={analyzing} onChange={onSymptom} />}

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
        <div className="big">{analyzing ? t('upload.analyzing') : t('upload.drop')}</div>
        <div className="hint">        {t('upload.hint', { max: maxUploadMB })}</div>
        <input
          ref={inputRef}
          type="file"
          accept=".pcap,.pcapng,.cap,.gz,.zst"
          disabled={analyzing}
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            if (file) onFile(file, rules, keylog)
            event.target.value = ''
          }}
        />
      </div>

      <div className="upload-actions">
        <button onClick={loadSample} disabled={analyzing}>
          {t('upload.sample')}
        </button>
      </div>

      {error && <div className="upload-error">{error}</div>}
      {tsharkHint && <div className="tshark-warn">{tsharkHint}</div>}
      {authHint && <div className="upload-error">{t('upload.authNotConfigured')}</div>}

      <TlsKeylogPicker keylog={keylog} disabled={analyzing} onChange={setKeylog} />

      <DecodeAsRules drafts={drafts} problems={problems} disabled={analyzing} onChange={setDrafts} />

      {onOpenSaved && <SavedCases onOpen={onOpenSaved} />}

      <CaptureGuide />

      <FirewallOutput onAnalyze={analyzing ? undefined : (file) => onFile(file, rules, keylog)} />

      <FirewallLogs />

      <ConfigReview />
    </div>
  )
}
