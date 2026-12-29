// Notice of a new release. The backend asks GitHub (backend/app/updates.py);
// this only decides whether to show what it found.

export interface UpdateStatus {
  enabled: boolean
  current: string
  newer: string | null
  url: string | null
}

export const SKIPPED_KEY = 'pcap.updateSkipped'
const RELEASES = 'https://github.com/sebaandrada-cell/PcapAnalyzer/releases/'

/** The release to announce, or null: up to date, unknown, or skipped by the user. */
export function releaseToAnnounce(status: Partial<UpdateStatus> | null, skipped: string | null): { version: string; url: string } | null {
  if (!status?.newer || !status.url?.startsWith(RELEASES) || status.newer === skipped) return null
  return { version: status.newer, url: status.url }
}
