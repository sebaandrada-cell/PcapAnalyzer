// "Start from the symptom": the technician picks what the user complains about
// before uploading, and the problem list is ordered by how well each finding
// explains that symptom. Pure module: `node --test src/symptoms.test.ts`.
import type { Issue, Severity } from './api.ts'
import { issueCategory, issueGuide, type Category, type Guide } from './issueGuide.ts'

export const SYMPTOMS = ['slow', 'noConnect', 'vpn', 'voip', 'wifi'] as const
export type Symptom = (typeof SYMPTOMS)[number]

/** 2: explains the symptom directly; 1: can contribute; 0: unrelated. */
export type Relevance = 0 | 1 | 2

interface Weights {
  guides: Partial<Record<Guide, Relevance>>
  categories: Partial<Record<Category, Relevance>>
  types?: Record<string, Relevance>
}

// Guides are more precise than categories (a "tcp" issue can be a block or a
// loss), so a guide weight wins over the category weight when both exist.
const WEIGHTS: Record<Symptom, Weights> = {
  slow: {
    guides: {
      tcpLoss: 2, tcpReceiver: 2, tcpLatency: 2, tcpTuning: 2, slowServer: 2, outage: 2, mtu: 2, dns: 1, http: 1, wifi: 1,
      tlsHandshake: 1, tcpIdle: 1,
      tcpBlocked: 0, l2Topology: 1, reach: 1, burst: 2, storm: 2, bgp: 1, database: 1,
    },
    categories: { tcp: 1, ip: 1, wifi: 1, dns: 1, http: 1 },
    types: {
      dns_slow: 2, http_slow: 2, wifi_low_data_rate: 2, wifi_channel_busy: 2, wifi_retries: 2,
      ip_fragmentation_high: 1, tcp_syn_unanswered: 1, ipv6_fallback: 2, quic_blocked: 1,
      saas_ssl_inspection: 1, saas_via_proxy: 1, saas_media_blocked: 1, asymmetric_route: 1,
    },
  },
  noConnect: {
    guides: {
      tcpBlocked: 2, dns: 2, tlsHandshake: 2, tlsCert: 2, dhcp: 2, rogue: 2, l2Addressing: 2, radius: 1,
      windows: 1, http: 1, icmp: 1, mtu: 1, tcpLatency: 1, tcpIdle: 1,
      outage: 1, tcpTuning: 0, reach: 2, storm: 2, bgp: 2, mail: 2, database: 2, burst: 0,
    },
    categories: { tcp: 1, dns: 2, tls: 2, dhcp: 2, lan: 1, auth: 1, http: 1 },
    types: {
      dns_slow: 1, http_slow: 0, tls_legacy_version: 1, tcp_resets: 1, http_proxy_auth: 2,
      http_proxy_connect_failed: 2, proxy_pac_missing: 2, captive_portal: 2, asymmetric_route: 2,
      quic_blocked: 1, ipv6_fallback: 1, ntp_clock_offset: 1, saas_ssl_inspection: 1,
    },
  },
  vpn: {
    guides: { vpn: 2, mtu: 2, icmp: 1, tcpLoss: 1, tcpBlocked: 1, routing: 1, tcpIdle: 2, outage: 2, tcpTuning: 1, reach: 2, bgp: 1 },
    categories: { vpn: 2, ip: 1 },
    types: { ntp_clock_offset: 1 },
  },
  voip: {
    guides: { voip: 2, tcpLoss: 1, mtu: 1, wifi: 1, outage: 2, reach: 1, burst: 2, storm: 1 },
    categories: { voip: 2, wifi: 1, ip: 1 },
    types: { saas_media_blocked: 2, saas_ssl_inspection: 1, saas_via_proxy: 1 },
  },
  wifi: {
    guides: { wifi: 2, radius: 2, dhcp: 1, l2Addressing: 1, rogue: 1, tcpLoss: 1, outage: 2 },
    categories: { wifi: 2, auth: 2, dhcp: 1, lan: 1 },
    types: { captive_portal: 2 },
  },
}

export function isSymptom(value: unknown): value is Symptom {
  return typeof value === 'string' && (SYMPTOMS as readonly string[]).includes(value)
}

/** How well an issue type explains the symptom. */
export function symptomRelevance(symptom: Symptom, type: string): Relevance {
  const weights = WEIGHTS[symptom]
  const exact = weights.types?.[type]
  if (exact !== undefined) return exact
  const guide = weights.guides[issueGuide(type)]
  if (guide !== undefined) return guide
  return weights.categories[issueCategory(type)] ?? 0
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 }

/**
 * Issues ordered for a symptom: direct matches first, then partial ones, then
 * the rest; most severe first inside each group, original order last. Info
 * findings that do not match never jump ahead of anything.
 */
export function sortForSymptom(issues: readonly Issue[], symptom: Symptom | null): Issue[] {
  const ranked = issues.map((issue, index) => ({
    issue,
    index,
    relevance: symptom ? symptomRelevance(symptom, issue.type) : 0,
  }))
  ranked.sort((a, b) => b.relevance - a.relevance
    || SEVERITY_RANK[a.issue.severity] - SEVERITY_RANK[b.issue.severity]
    || a.index - b.index)
  return ranked.map(({ issue }) => issue)
}

/** Number of issues that explain the symptom directly. */
export function directMatches(issues: readonly Issue[], symptom: Symptom): number {
  return issues.filter((issue) => symptomRelevance(symptom, issue.type) === 2).length
}

const STORAGE_KEY = 'pcap.symptom'

/** The symptom chosen on the upload screen, kept for this browser tab. */
export function loadSymptom(): Symptom | null {
  try {
    const value = sessionStorage.getItem(STORAGE_KEY)
    return isSymptom(value) ? value : null
  } catch {
    return null
  }
}

export function saveSymptom(symptom: Symptom | null): void {
  try {
    if (symptom) sessionStorage.setItem(STORAGE_KEY, symptom)
    else sessionStorage.removeItem(STORAGE_KEY)
  } catch {
    /* storage blocked: the choice lasts until the page reloads */
  }
}
