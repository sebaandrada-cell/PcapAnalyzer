// The verdict at the top of the dashboard: one sentence with the most likely
// cause, how sure the app is, and which finding backs it. Built from the
// findings, the capture quality and the symptom the technician picked; no AI.
// Pure module: `node --test src/verdict.test.ts`.
import type { AnalysisResult, Issue, Severity } from './api.ts'
import { issueGuide, type Guide } from './issueGuide.ts'
import { rankIssues } from './ticketText.ts'
import { symptomRelevance, type Symptom } from './symptoms.ts'

export type Confidence = 'high' | 'medium' | 'low'

export interface Verdict {
  /** i18n key of the headline (`verdict.guide.<guide>` or `verdict.clean`). */
  key: string
  /** The far end of the main finding: "10.2.0.8:445", or an address. Untrusted text. */
  target: string | null
  confidence: Confidence
  /** Why the confidence is not high, as i18n keys under `verdict.why`. */
  reasons: string[]
  /** The finding that backs the headline. */
  issue: Issue | null
  /** Other critical or warning findings of another kind. */
  others: number
}

const LOWER: Record<Confidence, Confidence> = { high: 'medium', medium: 'low', low: 'low' }
const BASE: Record<Severity, Confidence> = { critical: 'high', warning: 'medium', info: 'low' }

/** The far end of a conversation "a:p <-> b:q" (the server side), or the text as it is. */
export function conversationTarget(conversation: string | null): string | null {
  if (!conversation) return null
  const ends = conversation.split(/\s*<->\s*/)
  const target = (ends[1] ?? ends[0]).trim()
  return target.length > 80 ? `${target.slice(0, 79)}…` : target || null
}

/** `missed`: the technician says the failure happened outside the capture. */
export function buildVerdict(result: AnalysisResult, symptom: Symptom | null, missed = false): Verdict {
  const quality = result.capture_quality?.verdict ?? 'good'
  const ranked = rankIssues(result.issues, symptom)
  const top = ranked.find((issue) => issue.severity !== 'info') ?? ranked[0] ?? null
  const reasons: string[] = []

  if (!top) {
    let confidence: Confidence = quality === 'good' ? 'medium' : 'low'
    if (quality !== 'good') reasons.push(quality === 'poor' ? 'qualityPoor' : 'qualityFair')
    if (result.summary.packets < 50) {
      confidence = 'low'
      reasons.push('fewPackets')
    }
    if (missed) {
      confidence = 'low'
      reasons.push('moment')
    }
    return { key: 'verdict.clean', target: null, confidence, reasons, issue: null, others: 0 }
  }

  let confidence = BASE[top.severity]
  if (top.severity === 'info') reasons.push('onlyInfo')
  if (quality === 'poor') {
    confidence = LOWER[confidence]
    reasons.push('qualityPoor')
  } else if (quality === 'fair' && confidence === 'high') {
    confidence = 'medium'
    reasons.push('qualityFair')
  }
  if (symptom && symptomRelevance(symptom, top.type) === 0) {
    confidence = LOWER[confidence]
    reasons.push('symptom')
  }
  if (missed) {
    confidence = LOWER[confidence]
    reasons.push('moment')
  }
  const guide: Guide = issueGuide(top.type)
  const others = result.issues.filter((issue) => issue !== top && issue.severity !== 'info'
    && issueGuide(issue.type) !== guide).length
  // Several unrelated serious problems: the headline is one of them, not "the" cause.
  if (others >= 3 && confidence === 'high') {
    confidence = 'medium'
    reasons.push('many')
  }
  return {
    key: `verdict.guide.${guide}`,
    target: conversationTarget(top.conversation),
    confidence,
    reasons,
    issue: top,
    others,
  }
}
