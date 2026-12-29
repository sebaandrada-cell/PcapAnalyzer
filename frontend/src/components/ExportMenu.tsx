import { useEffect, useRef, useState } from 'react'
import type { AnalysisResult } from '../api'
import { downloadPng, downloadText, NO_EXPORT_CLASS, tableRows } from '../exportDom'
import { chartCsv, exportFileName, issuesToCsv, rowsToCsv } from '../exportData'
import { useSettings } from '../settings'
import AnonymizedExport from './AnonymizedExport'

interface Props {
  result: AnalysisResult
  captureFile: File | null
  demo: boolean
}

interface Entry {
  key: string
  label: string
  element: HTMLElement
  tables: HTMLTableElement[]
  kind: 'issues' | 'packets' | 'generic'
  /** Blocks drawn as charts or lists name their data here (data-export). */
  dataKind: string | null
}

// Every block of the dashboard that can be exported, read from the page when
// the menu opens: the CSV is the table the user sees, the PNG is the block itself.
function collectEntries(summaryLabel: string): Entry[] {
  const blocks = document.querySelectorAll<HTMLElement>('#root .metrics, #root .investigation, #root .card')
  const entries: Entry[] = []
  blocks.forEach((element, index) => {
    if (element.closest('.modal-overlay, .export-menu') || element.closest('[hidden]:not(.tab-panel, .fold-body)')) return
    // A card inside another exported block (none today) would export twice.
    if (element.parentElement?.closest('#root .card, #root .investigation')) return
    const heading = element.querySelector('h2')
    const label = element.classList.contains('metrics') ? summaryLabel : (heading?.innerText.trim() || `#${index + 1}`)
    const kind = element.classList.contains('issues-card') ? 'issues' : element.id === 'packet-list' ? 'packets' : 'generic'
    const tables = kind === 'generic' ? Array.from(element.querySelectorAll('table')) : []
    entries.push({ key: `${index}`, label, element, tables, kind, dataKind: element.dataset.export ?? null })
  })
  return entries
}

export default function ExportMenu({ result, captureFile, demo }: Props) {
  const issues = result.issues
  const captureName = result.file.name
  const { t, lang } = useSettings()
  const [open, setOpen] = useState(false)
  const [entries, setEntries] = useState<Entry[]>([])
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const wrap = useRef<HTMLDivElement>(null)
  const toggle = useRef<HTMLButtonElement>(null)
  const panel = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    setEntries(collectEntries(t('nav.summary')))
    setError(null)
    window.setTimeout(() => panel.current?.querySelector<HTMLButtonElement>('button')?.focus(), 0)
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false)
        toggle.current?.focus()
      }
    }
    const onClick = (event: MouseEvent) => {
      if (!wrap.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onClick)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onClick)
    }
  }, [open, t])

  const exportCsv = (entry: Entry, table?: HTMLTableElement, part?: number) => {
    const text = entry.kind === 'issues' ? issuesToCsv(issues, t, lang) : rowsToCsv(tableRows(table!))
    const section = part ? `${entry.label}-${part}` : entry.label
    downloadText(text, exportFileName(section, captureName, 'csv'))
  }

  const exportPng = async (entry: Entry) => {
    setBusy(entry.key)
    setError(null)
    try {
      await downloadPng(entry.element, exportFileName(entry.label, captureName, 'png'))
    } catch (err) {
      setError(t('exportMenu.failed', { error: err instanceof Error ? err.message : String(err) }))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className={`export-menu ${NO_EXPORT_CLASS}`} ref={wrap}>
      <button
        ref={toggle}
        type="button"
        className="section-nav-item export-toggle"
        aria-expanded={open}
        aria-controls="export-panel"
        onClick={() => setOpen((value) => !value)}
      >
        {t('exportMenu.button')} <span aria-hidden="true">▾</span>
      </button>
      {open && (
        <div className="export-panel" id="export-panel" ref={panel} role="region" aria-label={t('exportMenu.title')}>
          <AnonymizedExport file={captureFile} demo={demo} />
          <p className="export-privacy">{t('exportMenu.privacy')}</p>
          <ul>
            {entries.map((entry) => (
              <li key={entry.key}>
                <span className="export-label">{entry.label}</span>
                <span className="export-actions">
                  {entry.kind === 'issues' && issues.length > 0 && (
                    <button type="button" className="chip small" onClick={() => exportCsv(entry)}
                      aria-label={t('exportMenu.csvOf', { section: entry.label })}>
                      CSV
                    </button>
                  )}
                  {entry.dataKind && (
                    <button type="button" className="chip small"
                      onClick={() => {
                        const text = chartCsv(entry.dataKind!, result)
                        if (text) downloadText(text, exportFileName(entry.label, captureName, 'csv'))
                      }}
                      aria-label={t('exportMenu.csvOf', { section: entry.label })}>
                      CSV
                    </button>
                  )}
                  {entry.tables.map((table, index) => (
                    <button key={index} type="button" className="chip small" onClick={() => exportCsv(entry, table, entry.tables.length > 1 ? index + 1 : undefined)}
                      aria-label={t('exportMenu.csvOf', { section: entry.tables.length > 1 ? `${entry.label} (${index + 1})` : entry.label })}>
                      {entry.tables.length > 1 ? `CSV ${index + 1}` : 'CSV'}
                    </button>
                  ))}
                  {entry.kind === 'packets' && <span className="export-hint">{t('exportMenu.packetsHint')}</span>}
                  <button type="button" className="chip small" onClick={() => exportPng(entry)} disabled={busy !== null}
                    aria-label={t('exportMenu.pngOf', { section: entry.label })}>
                    {busy === entry.key ? t('exportMenu.working') : 'PNG'}
                  </button>
                </span>
              </li>
            ))}
          </ul>
          {error && <p className="export-error" role="alert">{error}</p>}
        </div>
      )}
    </div>
  )
}
