// The tabs of the report and the places inside them that other parts of the
// page jump to. Pure module: `node --test src/sectionNav.test.ts`.

export type ReportTab = 'summary' | 'compare' | 'issues' | 'investigation' | 'traffic' | 'packets' | 'tools'

/** What stays on screen, one after another, in presentation mode. */
export const PRESENTED_TABS: readonly ReportTab[] = ['summary', 'issues', 'traffic']

/** Tabs of this report, in reading order: what happens, what to do, the proof. */
export function reportTabs(hasReference: boolean): ReportTab[] {
  return ['summary', ...(hasReference ? ['compare' as const] : []), 'issues', 'investigation', 'traffic', 'packets', 'tools']
}

/** The tab of a history entry, or the summary when this report does not have it. */
export function validTab(tab: string | null, tabs: readonly ReportTab[]): ReportTab {
  return tabs.find((key) => key === tab) ?? 'summary'
}

/** DOM id of each block that something else jumps to. */
export const SECTION_TARGET = {
  issues: 'section-issues',
  compare: 'section-compare',
  packets: 'section-packets',
} as const

/**
 * Go to a block that may just have come on screen with its tab, and move the
 * keyboard focus there, so the next Tab continues from it. It flashes briefly
 * so the eye finds it.
 */
// Touches the DOM: only called from components, never from the tests.
export function jumpToSection(target: string) {
  const element = document.getElementById(target)
  if (!element) return
  element.scrollIntoView({ behavior: 'auto', block: 'start' })
  element.focus({ preventScroll: true })
  element.classList.remove('nav-flash')
  // Restart the animation when the same section is chosen twice.
  void element.offsetWidth
  element.classList.add('nav-flash')
  window.setTimeout(() => element.classList.remove('nav-flash'), 1300)
}
