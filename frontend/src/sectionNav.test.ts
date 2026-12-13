import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult } from './api.ts'
import { navSections } from './sectionNav.ts'

const base = {
  issues: [],
  http_requests: [],
  dns_queries: [],
  dhcp_leases: [],
  tls_sessions: [],
  expert_info: [],
  capture_quality: { notes: [] },
} as unknown as AnalysisResult

test('an empty capture lists only the sections that always render', () => {
  assert.deepEqual(navSections(base, false).map((s) => s.key),
    ['summary', 'issues', 'investigation', 'traffic', 'packets'])
})

test('optional sections appear when they have content, problems stay second', () => {
  const full = {
    ...base,
    dns_queries: [{}],
    expert_info: [{}],
    capture_quality: { notes: [{}] },
  } as unknown as AnalysisResult
  const keys = navSections(full, true).map((s) => s.key)
  assert.deepEqual(keys,
    ['summary', 'issues', 'compare', 'quality', 'investigation', 'traffic', 'packets', 'expert', 'protocols'])
  assert.equal(navSections(full, true)[1].target, 'section-issues')
})

test('sections never repeat a target', () => {
  const targets = navSections({ ...base, tls_sessions: [{}] } as unknown as AnalysisResult, true).map((s) => s.target)
  assert.equal(new Set(targets).size, targets.length)
})
