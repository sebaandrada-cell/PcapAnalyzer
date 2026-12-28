import { useMemo, useRef, useState } from 'react'
import type { AnalysisResult } from '../api'
import { MAX_CONFIG_CHARS, parseConfig, reviewConfig, type ConfigFinding, type ParsedConfig } from '../configReview'
import { useSettings } from '../settings'
import ConfigGenerator from './ConfigGenerator'

interface Props {
  /** The analysed capture, to tie the review to its findings. Absent on the upload screen. */
  result?: AnalysisResult
}

function Commands({ lines }: { lines: string[] }) {
  const { t } = useSettings()
  const [copied, setCopied] = useState(false)
  if (lines.length === 0) return null
  const text = lines.join('\n')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  }
  return (
    <div className="cmd-block">
      <div className="cmd-block-head">
        <span>{t('configReview.commands')}</span>
        <button type="button" className="chip small" onClick={copy}>
          {copied ? t('configReview.copied') : t('configReview.copy')}
        </button>
      </div>
      <pre className="fw-commands">{text}</pre>
    </div>
  )
}

function FindingCard({ finding }: { finding: ConfigFinding }) {
  const { t } = useSettings()
  const base = `configReview.finding.${finding.code}`
  const policy = finding.code.startsWith('policy')
  return (
    <div className={`fw-finding sev-${finding.severity}`}>
      <div className="fw-finding-title">
        {finding.fromCapture && <span className="config-tag">{t('configReview.fromCapture')}</span>}
        {t(`${base}.title`, finding.params)}
      </div>
      <p>{t(`${base}.what`, finding.params)}</p>
      {policy && finding.params.maybe !== '' && <p className="fw-via">{t('configReview.maybe', { list: finding.params.maybe })}</p>}
      {policy && <p className="fw-via">{t('configReview.zonesNote')}</p>}
      <p>
        <strong>{t('configReview.fixTitle')}:</strong> {t(`${base}.fix`, finding.params)}
      </p>
      <Commands lines={finding.fix} />
    </div>
  )
}

function ConfigInput({
  value,
  onChange,
  placeholder,
  onTooBig,
}: {
  value: string
  onChange: (text: string) => void
  placeholder: string
  onTooBig: (tooBig: boolean) => void
}) {
  const { t } = useSettings()
  const fileRef = useRef<HTMLInputElement>(null)
  return (
    <>
      <textarea
        className="fw-textarea"
        value={value.length > 200_000 ? `${value.slice(0, 200_000)}\n…` : value}
        readOnly={value.length > 200_000}
        onChange={(event) => {
          onTooBig(false)
          onChange(event.target.value)
        }}
        aria-label={t('configReview.summaryStandalone')}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        rows={6}
      />
      <div className="decode-as-row">
        <button type="button" className="chip small" onClick={() => fileRef.current?.click()}>
          {t('configReview.loadFile')}
        </button>
        {value && (
          <button type="button" className="chip small" onClick={() => onChange('')}>
            {t('configReview.clear')}
          </button>
        )}
        <input
          ref={fileRef}
          type="file"
          accept=".conf,.cfg,.txt,.xml,text/plain,text/xml,application/xml"
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            onTooBig(file.size > MAX_CONFIG_CHARS)
            file.slice(0, MAX_CONFIG_CHARS).text().then(onChange).catch(() => undefined)
          }}
        />
      </div>
    </>
  )
}

function Status({ parsed }: { parsed: ParsedConfig }) {
  const { t } = useSettings()
  if (parsed.vendor === null) return <p className="capture-guide-invalid">{t('configReview.unknown')}</p>
  const vendor = t(`configReview.vendor.${parsed.vendor}`)
  if (!parsed.model) return <p className="capture-guide-invalid">{t('configReview.broken', { vendor })}</p>
  const model = parsed.model
  return (
    <p className="fw-detected">
      {t('configReview.detected', {
        vendor,
        host: model.hostname ? ` · ${model.hostname}` : '',
        version: model.version ? ` · ${model.version}` : '',
        rules: model.rules.length,
        tunnels: model.tunnels.length,
        masked: model.masked,
      })}
    </p>
  )
}

/** FortiGate / Palo Alto configuration review, tied to the capture when there is one. Runs in the browser. */
export default function ConfigReview({ result }: Props) {
  const { t } = useSettings()
  const [text, setText] = useState('')
  const [other, setOther] = useState('')
  const [tooBig, setTooBig] = useState(false)
  const [otherTooBig, setOtherTooBig] = useState(false)
  const parsed = useMemo(() => (text.trim() ? parseConfig(text) : null), [text])
  const parsedOther = useMemo(() => (other.trim() ? parseConfig(other) : null), [other])
  const findings = useMemo(
    () => (parsed?.model ? reviewConfig(parsed.model, result?.issues ?? [], parsedOther?.model ?? null).findings : []),
    [parsed, parsedOther, result],
  )

  return (
    <details className="capture-guide fw-output" id="config-review">
      <summary>{t(result ? 'configReview.summary' : 'configReview.summaryStandalone')}</summary>
      <p className="capture-guide-intro">{t('configReview.intro')}</p>
      {result && <p className="capture-guide-intro">{t('configReview.introCapture')}</p>}
      <ConfigInput value={text} onChange={setText} placeholder={t('configReview.placeholder')} onTooBig={setTooBig} />
      {parsed && (
        <div className="fw-result" aria-live="polite">
          <Status parsed={parsed} />
          {(parsed.truncated || tooBig) && <p className="capture-guide-intro">{t('configReview.truncated')}</p>}
          {parsed.model && findings.length === 0 && <p className="capture-guide-intro">{t('configReview.none')}</p>}
          {findings.map((finding, index) => (
            <FindingCard key={`${finding.code}-${index}`} finding={finding} />
          ))}
        </div>
      )}
      {parsed?.model && (
        <details className="issue-more">
          <summary>{t('configReview.second')}</summary>
          <p className="capture-guide-intro">{t('configReview.secondHelp')}</p>
          <ConfigInput value={other} onChange={setOther} placeholder={t('configReview.secondPlaceholder')} onTooBig={setOtherTooBig} />
          {parsedOther && <Status parsed={parsedOther} />}
          {(parsedOther?.truncated || otherTooBig) && <p className="capture-guide-intro">{t('configReview.truncated')}</p>}
        </details>
      )}
      <ConfigGenerator model={parsed?.model ?? null} />
    </details>
  )
}
