// The report as an entry of the browser history, and what the tab is called.
// Pure module: `node --test src/reportHistory.test.ts`.
//
// The address does not change: the entry carries a mark in `history.state`. So
// the Back button goes from the report to the upload screen instead of leaving
// the app, and Forward returns to the report, which stays in memory.

const APP = 'PcapAnalyzer'
const MAX_NAME = 60
// Control characters and the marks that reorder text: a file name could use
// them to make the tab read as something else.
const HIDDEN = /[\p{Cc}\p{Cf}]/gu

export const REPORT_ENTRY = { pcapReport: true } as const

export function isReportEntry(state: unknown): boolean {
  return typeof state === 'object' && state !== null && (state as { pcapReport?: unknown }).pcapReport === true
}

/** "office.pcap · PcapAnalyzer", or just the app when no capture is on screen. */
export function pageTitle(capture: string | null): string {
  const name = (capture ?? '').replace(HIDDEN, '').trim()
  if (name === '') return APP
  // The end tells captures apart ("…-after-change.pcapng"), so the middle goes.
  const short = name.length > MAX_NAME ? `${name.slice(0, 34)}…${name.slice(-(MAX_NAME - 35))}` : name
  return `${short} · ${APP}`
}
