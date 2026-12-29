import { useMemo, useState } from 'react'
import type { AnalysisResult } from '../api'
import { exportFileName } from '../exportData'
import { downloadText } from '../exportDom'
import { useSettings } from '../settings'
import type { CaptureContext } from '../captureContext'
import type { Symptom } from '../symptoms'
import { buildTicketText, type TicketAudience, type TicketFormat } from '../ticketText'

interface Props {
  result: AnalysisResult
  symptom: Symptom | null
  context: CaptureContext
}

/** Ticket / provider summary to copy, built in the browser from the analysis. */
export default function TicketText({ result, symptom, context }: Props) {
  const { t, lang } = useSettings()
  const [audience, setAudience] = useState<TicketAudience>('ticket')
  const [format, setFormat] = useState<TicketFormat>('markdown')
  // Internal addresses go to the provider hidden unless the technician says otherwise.
  const [maskTicket, setMaskTicket] = useState(false)
  const [maskVendor, setMaskVendor] = useState(true)
  const [copied, setCopied] = useState(false)
  const maskInternal = audience === 'vendor' ? maskVendor : maskTicket

  const text = useMemo(
    () => buildTicketText(result, { audience, format, lang, symptom, context, maskInternal }, t),
    [result, audience, format, lang, symptom, context, maskInternal, t],
  )

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  }

  const download = () => {
    const name = exportFileName(t(audience === 'vendor' ? 'ticket.audienceVendor' : 'ticket.title'), result.file.name, 'csv')
      .replace(/\.csv$/, format === 'markdown' ? '.md' : '.txt')
    downloadText(text, name, format === 'markdown' ? 'text/markdown;charset=utf-8' : 'text/plain;charset=utf-8')
  }

  return (
    <section className="card ticket-card" aria-labelledby="ticket-title">
      <h2 id="ticket-title" className="card-title">{t('ticket.title')}</h2>
      <p className="card-sub">{t('ticket.intro')}</p>
      <div className="ticket-controls">
        <div className="segmented" role="group" aria-label={t('ticket.audience')}>
          {(['ticket', 'vendor'] as const).map((option) => (
            <button key={option} type="button" className={audience === option ? 'active' : undefined}
              aria-pressed={audience === option} onClick={() => setAudience(option)}>
              {t(option === 'ticket' ? 'ticket.audienceTicket' : 'ticket.audienceVendor')}
            </button>
          ))}
        </div>
        <div className="segmented" role="group" aria-label={t('ticket.format')}>
          {(['markdown', 'text'] as const).map((option) => (
            <button key={option} type="button" className={format === option ? 'active' : undefined}
              aria-pressed={format === option} onClick={() => setFormat(option)}>
              {t(option === 'markdown' ? 'ticket.formatMarkdown' : 'ticket.formatText')}
            </button>
          ))}
        </div>
        <label className="ticket-mask">
          <input
            type="checkbox"
            checked={maskInternal}
            onChange={(event) => (audience === 'vendor' ? setMaskVendor : setMaskTicket)(event.target.checked)}
          />
          {t('ticket.mask')}
        </label>
        <span className="ticket-actions">
          <button type="button" className="chip small" onClick={copy}>
            {copied ? t('ticket.copied') : t('ticket.copy')}
          </button>
          <button type="button" className="chip small" onClick={download}>
            {t('ticket.download', { ext: format === 'markdown' ? '.md' : '.txt' })}
          </button>
        </span>
      </div>
      <pre className="ticket-text" tabIndex={0} aria-label={t('ticket.title')}>{text}</pre>
    </section>
  )
}
