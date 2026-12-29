// The report as an entry of the browser history, and what the tab is called.
// Pure module: `node --test src/reportHistory.test.ts`.
//
// The address does not change: each tab opened adds an entry with a mark in
// `history.state`. So Back returns from the packets to the finding they prove,
// and from the first tab to the upload screen instead of leaving the app;
// Forward returns to the report, which stays in memory.

const APP = 'PcapAnalyzer'
const MAX_NAME = 60
// Control characters and the marks that reorder text: a file name could use
// them to make the tab read as something else.
const HIDDEN = /[\p{Cc}\p{Cf}]/gu

interface ReportEntry {
  pcapReport: true
  /** Tab on screen. */
  tab: string
  /** Entries of the report since the upload screen, to leave them all at once. */
  depth: number
  /** Where the page was when another tab was opened from this one. */
  scroll?: number
}

export function reportEntry(tab: string, depth: number, scroll?: number): ReportEntry {
  return scroll === undefined ? { pcapReport: true, tab, depth } : { pcapReport: true, tab, depth, scroll }
}

export function isReportEntry(state: unknown): state is ReportEntry {
  if (typeof state !== 'object' || state === null) return false
  const entry = state as Partial<ReportEntry>
  return entry.pcapReport === true && typeof entry.tab === 'string' && Number.isInteger(entry.depth)
}

export const entryTab = (state: unknown): string | null => (isReportEntry(state) ? state.tab : null)
export const entryScroll = (state: unknown): number | null =>
  (isReportEntry(state) && typeof state.scroll === 'number' ? state.scroll : null)
export const entryDepth = (state: unknown): number => (isReportEntry(state) ? state.depth : 0)

/** "office.pcap · PcapAnalyzer", or just the app when no capture is on screen. */
export function pageTitle(capture: string | null): string {
  const name = (capture ?? '').replace(HIDDEN, '').trim()
  if (name === '') return APP
  // The end tells captures apart ("…-after-change.pcapng"), so the middle goes.
  const short = name.length > MAX_NAME ? `${name.slice(0, 34)}…${name.slice(-(MAX_NAME - 35))}` : name
  return `${short} · ${APP}`
}
