import { useEffect, useMemo, useRef, useState } from 'react'
import type { AnalysisResult } from '../api'
import {
  MAX_LOG_CHARS,
  correlate,
  logFindings,
  parseLogs,
  protoName,
  type LogEntry,
  type LogFinding,
} from '../firewallLogs'
import { useSettings } from '../settings'

interface Props {
  /** The analysed capture, to find its conversations in the log. Absent on the upload screen. */
  result?: AnalysisResult
  /** Open a TCP conversation of the capture. */
  onSelectStream?: (streamId: number) => void
  /** Receives the parsed lines, for the timeline. */
  onEntries?: (entries: LogEntry[]) => void
}

function FindingCard({ finding, entries }: { finding: LogFinding; entries: LogEntry[] }) {
  const { t, lang } = useSettings()
  const zoned = finding.entryIndexes.some((i) => entries[i]?.zoned)
  const fmt = (time: number) =>
    new Date(time * 1000).toLocaleString(lang, zoned ? undefined : { timeZone: 'UTC' })
  const target = finding.dst
    ? `${finding.dst}${finding.dport !== null ? `:${finding.dport}` : ''}`
    : t('fwLogs.any')
  const params = {
    count: finding.count,
    proto: protoName(finding.proto),
    target,
    rule: finding.rule ?? '?',
    detail: finding.detail ?? '?',
    side: t(`fwLogs.side.${finding.detail === 'client' ? 'client' : 'server'}`),
  }
  const base = `fwLogs.finding.${finding.code}`
  return (
    <div className={`fw-finding sev-${finding.severity}`}>
      <div className="fw-finding-title">{t(`${base}.title`, params)}</div>
      <p>{t(`${base}.what`, params)}</p>
      <p>
        <strong>{t('fwLogs.fixTitle')}:</strong> {t(`${base}.fix`, params)}
      </p>
      {finding.sources.length > 0 && (
        <p className="fw-via">{t('fwLogs.sources', { list: finding.sources.join(', ') })}</p>
      )}
      {finding.firstTime !== null && finding.lastTime !== null && (
        <p className="fw-via">
          {finding.firstTime === finding.lastTime
            ? t('fwLogs.at', { from: fmt(finding.firstTime) })
            : t('fwLogs.when', { from: fmt(finding.firstTime), to: fmt(finding.lastTime) })}
        </p>
      )}
    </div>
  )
}

/** Firewall log (FortiGate / Palo Alto) explained and matched against the capture, in the browser. */
export default function FirewallLogs({ result, onSelectStream, onEntries }: Props) {
  const { t } = useSettings()
  const [text, setText] = useState('')
  const [tooBig, setTooBig] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)
  const parsed = useMemo(() => (text.trim() ? parseLogs(text) : null), [text])
  const findings = useMemo(() => (parsed ? logFindings(parsed.entries) : []), [parsed])
  useEffect(() => {
    onEntries?.(parsed?.entries ?? [])
  }, [parsed, onEntries])
  const correlation = useMemo(
    () => (parsed && result && parsed.entries.length > 0 ? correlate(parsed.entries, result) : null),
    [parsed, result],
  )

  return (
    <details className="capture-guide fw-output" id="fw-logs">
      <summary>{t(result ? 'fwLogs.summary' : 'fwLogs.summaryStandalone')}</summary>
      <p className="capture-guide-intro">{t('fwLogs.intro')}</p>
      {result && <p className="capture-guide-intro">{t('fwLogs.introCapture')}</p>}
      <textarea
        className="fw-textarea"
        value={text.length > 200_000 ? `${text.slice(0, 200_000)}\n…` : text}
        readOnly={text.length > 200_000}
        onChange={(event) => {
          setTooBig(false)
          setText(event.target.value)
        }}
        aria-label={t(result ? 'fwLogs.summary' : 'fwLogs.summaryStandalone')}
        placeholder={t('fwLogs.placeholder')}
        spellCheck={false}
        rows={6}
      />
      <div className="decode-as-row">
        <button type="button" className="chip small" onClick={() => fileRef.current?.click()}>
          {t('fwLogs.loadFile')}
        </button>
        {text && (
          <button type="button" className="chip small" onClick={() => setText('')}>
            {t('fwLogs.clear')}
          </button>
        )}
        <input
          ref={fileRef}
          type="file"
          accept=".log,.txt,.csv,text/plain,text/csv"
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            setTooBig(file.size > MAX_LOG_CHARS)
            file.slice(0, MAX_LOG_CHARS).text().then(setText).catch(() => undefined)
          }}
        />
      </div>

      {parsed && (
        <div className="fw-result" aria-live="polite">
          {parsed.format === null ? (
            <p className="capture-guide-invalid">{t('fwLogs.unknown')}</p>
          ) : (
            <p className="fw-detected">
              {t('fwLogs.detected', { format: t(`fwLogs.format.${parsed.format}`), entries: parsed.entries.length })}
              {parsed.skipped > 0 && <> {t('fwLogs.skipped', { skipped: parsed.skipped })}</>}
            </p>
          )}
          {(parsed.truncated || tooBig) && <p className="capture-guide-intro">{t('fwLogs.truncated')}</p>}
          {correlation && (
            <p className="capture-guide-intro">
              {correlation.inWindow === null
                ? t('fwLogs.noZone')
                : correlation.inWindow === 0
                  ? t('fwLogs.noWindow')
                  : t('fwLogs.window', { inWindow: correlation.inWindow, zoned: correlation.zoned })}
            </p>
          )}
          {parsed.format !== null && findings.length === 0 && (
            <p className="capture-guide-intro">{t('fwLogs.noFindings')}</p>
          )}
          {findings.map((finding, index) => (
            <FindingCard key={index} finding={finding} entries={parsed.entries} />
          ))}
          {correlation && (
            <div className="fw-trace">
              <div className="fw-finding-title">{t('fwLogs.inCapture')}</div>
              {correlation.matches.length === 0 ? (
                <p className="capture-guide-intro">{t('fwLogs.inCaptureNone')}</p>
              ) : (
                <ul className="fw-matches">
                  {correlation.matches.slice(0, 50).map((match) => (
                    <li key={`${match.proto}:${match.streamId}`}>
                      <code>
                        {match.proto}.stream {match.streamId} · {match.label}
                      </code>{' '}
                      {Object.entries(match.actions)
                        .map(([action, count]) => `${t(`fwLogs.action.${action}`)} ×${count}`)
                        .join(', ')}
                      {match.rules.length > 0 && <> · {t('fwLogs.rules', { rules: match.rules.join(', ') })}</>}
                      {match.viaNat && <> · {t('fwLogs.viaNat')}</>}
                      {match.proto === 'tcp' && onSelectStream && (
                        <>
                          {' '}
                          <button type="button" className="link" onClick={() => onSelectStream(match.streamId)}>
                            {t('fwLogs.view')}
                          </button>
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </details>
  )
}
