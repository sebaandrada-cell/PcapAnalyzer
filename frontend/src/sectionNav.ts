// Which report sections the navigation bar lists, in page order, with the
// count the problems entry shows. Pure module: `node --test src/sectionNav.test.ts`.
import type { AnalysisResult } from './api.ts'

export type SectionKey =
  | 'summary' | 'quality' | 'compare' | 'investigation' | 'issues' | 'traffic' | 'packets' | 'expert' | 'protocols'

export interface NavSection {
  key: SectionKey
  /** id of the element the entry jumps to. */
  target: string
}

/** DOM id of each section wrapper in the dashboard. */
export const SECTION_TARGET: Record<SectionKey, string> = {
  summary: 'section-summary',
  quality: 'section-quality',
  compare: 'section-compare',
  investigation: 'section-investigation',
  issues: 'section-issues',
  traffic: 'section-traffic',
  packets: 'section-packets',
  expert: 'section-expert',
  protocols: 'section-protocols',
}

/** Sections that render for this result; empty sections are left out of the menu. */
export function navSections(result: AnalysisResult, hasReference: boolean): NavSection[] {
  // Page order, except that the problems come right after the summary: they
  // are what most people open the report for.
  const keys: SectionKey[] = ['summary', 'issues']
  if (hasReference) keys.push('compare')
  if ((result.capture_quality?.notes.length ?? 0) > 0) keys.push('quality')
  keys.push('investigation', 'traffic', 'packets')
  if ((result.expert_info?.length ?? 0) > 0) keys.push('expert')
  if (result.http_requests.length + result.dns_queries.length + (result.dhcp_leases?.length ?? 0)
    + result.tls_sessions.length > 0) keys.push('protocols')
  return keys.map((key) => ({ key, target: SECTION_TARGET[key] }))
}

/**
 * Scroll to a section and move keyboard focus to it, so the next Tab continues
 * from there. The target briefly flashes so the eye finds it.
 */
// Touches the DOM: only called from components, never from the tests.
export function jumpToSection(target: string) {
  const element = document.getElementById(target)
  if (!element) return
  const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false
  element.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' })
  element.focus({ preventScroll: true })
  element.classList.remove('nav-flash')
  // Restart the animation when the same section is chosen twice.
  void element.offsetWidth
  element.classList.add('nav-flash')
  window.setTimeout(() => element.classList.remove('nav-flash'), 1300)
}
