// CSV building for the export menu: the tables the dashboard shows, the problem
// list and the TCP graph points. Pure module: `node --test src/exportData.test.ts`.
import type { AnalysisResult, Issue } from './api.ts'
import { issueFilter } from './issueFilter.ts'
import { evidenceRows, issueCategory } from './issueGuide.ts'
import { csvCell } from './packetView.ts'

/** CSV with a BOM-less body and CRLF line ends; every cell goes through csvCell. */
export function rowsToCsv(rows: readonly (readonly (string | number | null | undefined)[])[]): string {
  return rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
}

type Translate = (key: string, params?: Record<string, string | number>) => string

/** The problem list as the UI shows it, plus the filter and the evidence shown in the technical view. */
export function issuesToCsv(issues: readonly Issue[], t: Translate, lang: 'es' | 'en'): string {
  const header = [
    t('exportMenu.colSeverity'), t('exportMenu.colFamily'), t('exportMenu.colTitle'), t('exportMenu.colDetail'),
    t('issues.typeTitle'), t('issues.conversationTitle'), t('issues.filterTitle'), t('exportMenu.colEvidence'),
  ]
  const rows = issues.map((issue) => [
    t(`issues.${issue.severity}`),
    t(`issues.category.${issueCategory(issue.type)}`),
    (lang === 'en' && issue.title_en) || issue.title,
    (lang === 'en' && issue.detail_en) || issue.detail,
    issue.type,
    issue.conversation ?? '',
    issueFilter(issue) ?? '',
    evidenceRows(issue.evidence).map((row) => `${row.key}=${row.value}`).join('; '),
  ])
  return rowsToCsv([header, ...rows])
}

/** Objects with the same keys (chart points) as CSV, keys as the header row. */
export function recordsToCsv<T extends object>(records: readonly T[]): string {
  if (records.length === 0) return ''
  const keys = Object.keys(records[0]) as (keyof T & string)[]
  return rowsToCsv([keys, ...records.map((record) => keys.map((key) => {
    const value = record[key]
    return typeof value === 'number' || typeof value === 'string' ? value : null
  }))])
}

/** Safe file name: `<section>-<capture>.<ext>`, ASCII letters, digits, dot, dash and underscore only. */
export function exportFileName(section: string, capture: string, ext: 'csv' | 'png'): string {
  const clean = (text: string) => text
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .toLowerCase()
  const captureBase = capture.replace(/\.(pcapng|pcap|cap)(\.(gz|zst))?$/i, '')
  const name = [clean(section) || 'export', clean(captureBase)].filter(Boolean).join('-').slice(0, 120)
  return `${name}.${ext}`
}

/** Text of a table cell as the user reads it: whitespace collapsed, trimmed. */
export function cellText(text: string): string {
  return text.replace(/\s+/g, ' ').trim()
}

/**
 * CSV for the blocks drawn as charts or lists rather than tables, built from
 * the same rows the block draws (top talkers: the six it lists).
 */
export function chartCsv(kind: string, result: AnalysisResult): string | null {
  if (kind === 'talkers') {
    return rowsToCsv([
      ['Address', 'Packets', 'Bytes sent', 'Bytes received', 'Bytes total'],
      ...result.conversations.top_talkers.slice(0, 6)
        .map((row) => [row.address, row.packets, row.bytes_sent, row.bytes_received, row.bytes_total]),
    ])
  }
  if (kind === 'protocols') {
    return rowsToCsv([
      ['Protocol', 'Packets', 'Bytes', 'Packets %', 'Bytes %'],
      ...result.protocols.map((row) => [row.protocol, row.packets, row.bytes, row.packet_pct, row.bytes_pct]),
    ])
  }
  if (kind === 'traffic') return recordsToCsv(result.time_series)
  return null
}
