import { useMemo, useRef, useState } from 'react'
import {
  FIREWALL_VENDORS,
  MAX_OUTPUT_CHARS,
  collectCommands,
  parseFirewallOutput,
  type FirewallVendor,
  type Finding,
  type Trace,
} from '../firewallOutput'
import { toPcap, type SnifferParse } from '../fortiSniffer'
import { useSettings } from '../settings'

type T = (key: string, params?: Record<string, string | number>) => string

// Short label for one step of a FortiGate trace or an ASA packet-tracer phase.
function stepText(step: string, t: T): string {
  const [kind, ...rest] = step.split(':')
  switch (kind) {
    case 'in':
      return t('fwOutput.step.in', { iface: rest.join(':') })
    case 'route':
      return t('fwOutput.step.route', { iface: rest[0], gw: rest.slice(1).join(':') })
    case 'session':
      if (rest[0] === 'new') return t('fwOutput.step.sessionNew', { id: rest.slice(1).join(':') })
      return t(rest[0] === 'reply' ? 'fwOutput.step.sessionReply' : 'fwOutput.step.sessionOriginal', {
        id: rest.slice(1).join(':'),
      })
    case 'nat': {
      const [from, to] = rest.slice(1).join(':').split('->')
      return t('fwOutput.step.nat', { type: rest[0], from, to: to ?? '' })
    }
    case 'ipsec':
      return t('fwOutput.step.ipsec', { name: rest.join(':') })
    case 'encrypted':
      return t('fwOutput.step.encrypted', { peer: rest.join(':') })
    case 'phase':
      return t('fwOutput.step.phase', { n: rest[0], type: rest[1], result: rest.slice(2).join(':') })
    default:
      return step
  }
}

function FindingCard({ finding }: { finding: Finding }) {
  const { t } = useSettings()
  const base = `fwOutput.finding.${finding.code}`
  return (
    <div className={`fw-finding sev-${finding.severity}`}>
      <div className="fw-finding-title">{t(`${base}.title`, finding.params)}</div>
      <p>{t(`${base}.what`, finding.params)}</p>
      <p>
        <strong>{t('fwOutput.fixTitle')}:</strong> {t(`${base}.fix`, finding.params)}
      </p>
      <details>
        <summary>{t('fwOutput.evidence')}</summary>
        <code className="fw-line">{finding.line}</code>
      </details>
    </div>
  )
}

function TraceCard({ trace }: { trace: Trace }) {
  const { t } = useSettings()
  const title = trace.src
    ? t('fwOutput.traceTitle', { proto: trace.proto ?? '', src: trace.src, dst: trace.dst ?? '' })
    : t('fwOutput.traceUnknown', { id: trace.id })
  return (
    <div className="fw-trace">
      <div className="fw-trace-head">
        <span className={`fw-verdict ${trace.verdict}`}>{t(`fwOutput.verdict.${trace.verdict}`)}</span>
        <span className="fw-trace-title">{title}</span>
        {trace.repeats > 1 && <span className="fw-repeats">{t('fwOutput.repeats', { n: trace.repeats })}</span>}
      </div>
      {trace.ingress && (
        <div className="fw-via">
          {trace.egress
            ? t('fwOutput.via', { ingress: trace.ingress, egress: trace.egress })
            : t('fwOutput.viaIn', { ingress: trace.ingress })}
        </div>
      )}
      {trace.findings.map((finding, index) => (
        <FindingCard key={index} finding={finding} />
      ))}
      {trace.steps.length > 0 && (
        <details>
          <summary>{t('fwOutput.stepsTitle')}</summary>
          <ol className="fw-steps">
            {trace.steps.map((step, index) => (
              <li key={index}>{stepText(step, t)}</li>
            ))}
          </ol>
        </details>
      )}
    </div>
  )
}

function HowTo() {
  const { t } = useSettings()
  const [vendor, setVendor] = useState<FirewallVendor>('fortigate')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('')
  const lines = useMemo(() => collectCommands(vendor, host, port), [vendor, host, port])
  return (
    <details className="fw-howto">
      <summary>{t('fwOutput.howTo')}</summary>
      <p className="capture-guide-intro">{t('fwOutput.howToIntro')}</p>
      <div className="capture-guide-platforms" role="radiogroup" aria-label={t('fwOutput.howTo')}>
        {FIREWALL_VENDORS.map((v) => (
          <button
            key={v}
            type="button"
            role="radio"
            aria-checked={vendor === v}
            className={`chip small${vendor === v ? ' active' : ''}`}
            onClick={() => setVendor(v)}
          >
            {t(`fwOutput.vendor.${v}`)}
          </button>
        ))}
      </div>
      <div className="capture-guide-fields">
        <label>
          {t('fwOutput.host')}
          <input value={host} onChange={(e) => setHost(e.target.value)} spellCheck={false} autoComplete="off" />
        </label>
        <label>
          {t('fwOutput.port')}
          <input value={port} onChange={(e) => setPort(e.target.value)} spellCheck={false} autoComplete="off" />
        </label>
      </div>
      <pre className="fw-commands">{lines.map((line) => (line === '# reproduce' ? `# ${t('fwOutput.reproduce')}` : line)).join('\n')}</pre>
    </details>
  )
}

function SnifferCard({ sniffer, onAnalyze }: { sniffer: SnifferParse; onAnalyze?: (file: File) => void }) {
  const { t } = useSettings()
  const [url, setUrl] = useState<string | null>(null)
  if (sniffer.packets.length === 0) return <p className="capture-guide-invalid">{t('fwOutput.sniffer.none')}</p>
  const file = () => {
    // Relative timestamps are placed at "now" so the capture does not start in 1970.
    const bytes = toPcap(sniffer.packets, Math.floor(Date.now() / 1000))
    return new File([bytes], 'fortigate-sniffer.pcap', { type: 'application/vnd.tcpdump.pcap' })
  }
  const download = () => {
    if (url) URL.revokeObjectURL(url)
    const next = URL.createObjectURL(file())
    setUrl(next)
    const link = document.createElement('a')
    link.href = next
    link.download = 'fortigate-sniffer.pcap'
    link.click()
  }
  const relative = !sniffer.packets[0].absolute
  return (
    <div className="fw-trace">
      <div className="fw-finding-title">{t('fwOutput.sniffer.title', { count: sniffer.packets.length })}</div>
      <p>
        {t('fwOutput.sniffer.what', {
          interfaces: sniffer.interfaces.length ? sniffer.interfaces.join(', ') : t('fwOutput.sniffer.noIface'),
        })}
      </p>
      {sniffer.broken > 0 && <p className="fw-via">{t('fwOutput.sniffer.broken', { count: sniffer.broken })}</p>}
      {sniffer.packets.some((p) => p.addedEthernet) && <p className="fw-via">{t('fwOutput.sniffer.addedEthernet')}</p>}
      {relative && <p className="fw-via">{t('fwOutput.sniffer.relative')}</p>}
      <div className="decode-as-row">
        {onAnalyze && (
          <button type="button" className="chip small active" onClick={() => onAnalyze(file())}>
            {t('fwOutput.sniffer.analyze')}
          </button>
        )}
        <button type="button" className="chip small" onClick={download}>
          {t('fwOutput.sniffer.download')}
        </button>
      </div>
    </div>
  )
}

/** Paste box for firewall CLI output, explained in the browser (nothing is uploaded). */
export default function FirewallOutput({ onAnalyze }: { onAnalyze?: (file: File) => void }) {
  const { t } = useSettings()
  const [text, setText] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const parsed = useMemo(() => (text.trim() ? parseFirewallOutput(text) : null), [text])
  const empty = parsed !== null && parsed.kind !== null && !parsed.sniffer && parsed.traces.length === 0 && parsed.findings.length === 0

  return (
    <details className="capture-guide fw-output" id="fw-output">
      <summary>{t('fwOutput.summary')}</summary>
      <p className="capture-guide-intro">{t('fwOutput.intro')}</p>
      <textarea
        className="fw-textarea"
        value={text}
        onChange={(event) => setText(event.target.value)}
        aria-label={t('fwOutput.summary')}
        placeholder={t('fwOutput.placeholder')}
        spellCheck={false}
        rows={8}
      />
      <div className="decode-as-row">
        <button type="button" className="chip small" onClick={() => fileRef.current?.click()}>
          {t('fwOutput.loadFile')}
        </button>
        {text && (
          <button type="button" className="chip small" onClick={() => setText('')}>
            {t('fwOutput.clear')}
          </button>
        )}
        <input
          ref={fileRef}
          type="file"
          accept=".txt,.log,text/plain"
          hidden
          onChange={(event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            file.slice(0, MAX_OUTPUT_CHARS).text().then(setText).catch(() => undefined)
          }}
        />
      </div>

      {parsed && (
        <div className="fw-result" aria-live="polite">
          {parsed.kind === null ? (
            <p className="capture-guide-invalid">{t('fwOutput.unknown')}</p>
          ) : (
            <p className="fw-detected">
              {t('fwOutput.detected', {
                kind: [parsed.kind, ...parsed.also].map((kind) => t(`fwOutput.kind.${kind}`)).join(' · '),
              })}
            </p>
          )}
          {text.length > MAX_OUTPUT_CHARS && <p className="capture-guide-intro">{t('fwOutput.truncated')}</p>}
          {empty && <p className="capture-guide-intro">{t('fwOutput.nothing')}</p>}
          {parsed.sniffer && <SnifferCard sniffer={parsed.sniffer} onAnalyze={onAnalyze} />}
          {parsed.traces.map((trace) => (
            <TraceCard key={trace.id} trace={trace} />
          ))}
          {parsed.findings.map((finding, index) => (
            <FindingCard key={index} finding={finding} />
          ))}
        </div>
      )}

      <HowTo />
    </details>
  )
}
