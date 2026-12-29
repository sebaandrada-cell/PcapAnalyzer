// Groups detected issues for navigation and troubleshooting: the family each
// issue belongs to (for the filter chips), the guide with plain-language checks
// for whoever is less familiar with the protocol, and the evidence as rows for
// whoever wants the raw values. Pure module: `node --test src/issueGuide.test.ts`.
import type { Issue, Severity } from './api.ts'

export const SEVERITIES: readonly Severity[] = ['critical', 'warning', 'info']

export const CATEGORIES = [
  'tcp', 'dns', 'tls', 'http', 'dhcp', 'ip', 'vpn', 'auth', 'lan', 'security', 'voip', 'wifi', 'services', 'other',
] as const
export type Category = (typeof CATEGORIES)[number]

export const GUIDES = [
  'tcpBlocked', 'tcpLoss', 'tcpReceiver', 'tcpLatency', 'tcpIdle', 'tcpTuning', 'outage', 'slowServer', 'dns', 'tlsHandshake', 'tlsCert', 'http', 'dhcp', 'rogue',
  'icmp', 'mtu', 'vpn', 'radius', 'windows', 'l2Addressing', 'l2Topology', 'security', 'voip', 'wifi',
  'services', 'routing', 'time', 'reach', 'snmp', 'bgp', 'mail', 'database', 'storm', 'burst', 'generic',
] as const
export type Guide = (typeof GUIDES)[number]

/** Number of numbered steps each guide has in i18n (`issueGuide.<guide>.steps.1..N`). */
export const GUIDE_STEPS = 3

const EXACT_CATEGORY: Record<string, Category> = {
  icmp_frag_needed: 'ip',
  pmtud_blackhole: 'ip',
  mss_low: 'ip',
  mss_not_clamped: 'vpn',
  df_exceeds_tunnel_mtu: 'vpn',
  ipsec_outer_fragmentation: 'vpn',
  esp_one_way: 'vpn',
  ip_duplicate: 'lan',
  routing_loop: 'lan',
  ipv6_rogue_ra: 'lan',
  dhcp_rogue_server: 'dhcp',
  port_scan: 'security',
  cleartext_credentials: 'security',
  insecure_protocol: 'security',
  disguised_executable_download: 'security',
  quic_blocked: 'services',
  wpad_not_found: 'services',
  proxy_pac_missing: 'services',
  captive_portal: 'http',
  ipv6_fallback: 'ip',
  asymmetric_route: 'ip',
  periodic_outage: 'lan',
  dhcpv6_no_response: 'dhcp',
  microburst_loss: 'tcp',
}

// Checked in order: the first prefix that matches wins.
const PREFIX_CATEGORY: readonly [string, Category][] = [
  ['tcp_', 'tcp'], ['dns_', 'dns'], ['tls_', 'tls'], ['http_', 'http'], ['dhcp_', 'dhcp'],
  ['icmp_', 'ip'], ['ip_', 'ip'], ['ike_', 'vpn'], ['tunnel_', 'vpn'],
  ['radius_', 'auth'], ['eap', 'auth'], ['windows_', 'auth'],
  ['arp_', 'lan'], ['stp_', 'lan'], ['fhrp_', 'lan'], ['ospf_', 'lan'],
  ['sip_', 'voip'], ['rtp_', 'voip'], ['wifi_', 'wifi'], ['saas_', 'services'], ['ntp_', 'services'],
  ['ping_', 'ip'], ['bgp_', 'lan'], ['broadcast_', 'lan'],
  ['snmp_', 'services'], ['smtp_', 'services'], ['sql_', 'services'],
]

/** Protocol family of an issue type, used by the filter chips. */
export function issueCategory(type: string): Category {
  const exact = EXACT_CATEGORY[type]
  if (exact) return exact
  for (const [prefix, category] of PREFIX_CATEGORY) if (type.startsWith(prefix)) return category
  return 'other'
}

const EXACT_GUIDE: Record<string, Guide> = {
  tcp_syn_rst: 'tcpBlocked',
  tcp_synack_rst: 'tcpBlocked',
  tcp_syn_unanswered: 'tcpBlocked',
  tcp_resets: 'tcpBlocked',
  tcp_retransmissions: 'tcpLoss',
  tcp_lost_segments: 'tcpLoss',
  tcp_dup_acks: 'tcpLoss',
  tcp_out_of_order: 'tcpLoss',
  tcp_zero_window: 'tcpReceiver',
  tcp_window_full: 'tcpReceiver',
  tcp_slow_handshake: 'tcpLatency',
  tcp_idle_cut: 'tcpIdle',
  tcp_no_window_scaling: 'tcpTuning',
  tcp_no_sack: 'tcpTuning',
  tcp_delayed_ack_stalls: 'tcpTuning',
  periodic_outage: 'outage',
  tcp_slow_response: 'slowServer',
  tls_suspicious_certificate: 'tlsCert',
  dhcp_rogue_server: 'rogue',
  ipv6_rogue_ra: 'rogue',
  icmp_frag_needed: 'mtu',
  pmtud_blackhole: 'mtu',
  mss_low: 'mtu',
  mss_not_clamped: 'mtu',
  df_exceeds_tunnel_mtu: 'mtu',
  tunnel_mtu_inferred: 'mtu',
  ipsec_outer_fragmentation: 'mtu',
  ip_duplicate: 'l2Addressing',
  // Overlapping fragments are an evasion technique or a broken stack, not an MTU issue.
  ip_fragment_overlap: 'security',
  routing_loop: 'l2Topology',
  quic_blocked: 'services',
  http_proxy_auth: 'services',
  http_proxy_connect_failed: 'services',
  proxy_pac_missing: 'services',
  wpad_not_found: 'services',
  captive_portal: 'services',
  ipv6_fallback: 'services',
  asymmetric_route: 'routing',
  ping_loss: 'reach',
  ping_unanswered: 'reach',
  snmp_unanswered: 'snmp',
  bgp_session_down: 'bgp',
  smtp_rejected: 'mail',
  sql_login_failed: 'database',
  sql_errors: 'database',
  broadcast_storm: 'storm',
  microburst_loss: 'burst',
}

const CATEGORY_GUIDE: Record<Category, Guide> = {
  tcp: 'generic', dns: 'dns', tls: 'tlsHandshake', http: 'http', dhcp: 'dhcp', ip: 'mtu', vpn: 'vpn',
  auth: 'radius', lan: 'l2Topology', security: 'security', voip: 'voip', wifi: 'wifi', services: 'services',
  other: 'generic',
}

/** Which troubleshooting guide fits an issue type. */
export function issueGuide(type: string): Guide {
  const exact = EXACT_GUIDE[type]
  if (exact) return exact
  if (type.startsWith('icmp_')) return 'icmp'
  if (type.startsWith('windows_')) return 'windows'
  if (type.startsWith('arp_')) return 'l2Addressing'
  if (type.startsWith('ntp_')) return 'time'
  return CATEGORY_GUIDE[issueCategory(type)]
}

export type SeverityCounts = Record<Severity, number>

export function severityCounts(issues: readonly Issue[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, warning: 0, info: 0 }
  for (const issue of issues) counts[issue.severity] = (counts[issue.severity] ?? 0) + 1
  return counts
}

/** Categories present in the list, in the fixed CATEGORIES order, with their counts. */
export function categoryCounts(issues: readonly Issue[]): [Category, number][] {
  const counts = new Map<Category, number>()
  for (const issue of issues) {
    const category = issueCategory(issue.type)
    counts.set(category, (counts.get(category) ?? 0) + 1)
  }
  return CATEGORIES.filter((category) => counts.has(category)).map((category) => [category, counts.get(category)!])
}

export interface IssueQuery {
  severity: Severity | null
  category: Category | null
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 }

/** Issues matching the query, most severe first (stable within a severity). */
export function filterIssues(issues: readonly Issue[], query: IssueQuery): Issue[] {
  return issues
    .map((issue, index) => ({ issue, index }))
    .filter(({ issue }) => (query.severity === null || issue.severity === query.severity)
      && (query.category === null || issueCategory(issue.type) === query.category))
    .sort((a, b) => SEVERITY_RANK[a.issue.severity] - SEVERITY_RANK[b.issue.severity] || a.index - b.index)
    .map(({ issue }) => issue)
}

export interface IssueGroup {
  type: string
  /** Most severe of the group. */
  severity: Severity
  issues: Issue[]
}

/** Findings of the same type together, each group where its first finding was. */
export function groupIssues(issues: readonly Issue[]): IssueGroup[] {
  const groups = new Map<string, IssueGroup>()
  for (const issue of issues) {
    const group = groups.get(issue.type)
    if (!group) {
      groups.set(issue.type, { type: issue.type, severity: issue.severity, issues: [issue] })
      continue
    }
    group.issues.push(issue)
    if (SEVERITY_RANK[issue.severity] < SEVERITY_RANK[group.severity]) group.severity = issue.severity
  }
  return [...groups.values()]
}

// Words that lead to the part that changes ("de 10.0.0.5"): left hanging once it goes.
const LINKING = new Set([
  'de', 'del', 'desde', 'hacia', 'a', 'al', 'en', 'con', 'por', 'para', 'el', 'la', 'cada', 'hasta', 'servidor',
  'of', 'from', 'to', 'towards', 'at', 'in', 'with', 'by', 'for', 'the', 'every', 'up', 'server',
])
const bareWord = (word: string): string => word.replace(/[:;,.→–-]+$/, '')

/**
 * What the titles of a group share: "Retransmisiones TCP elevadas (22.2%)" and
 * "(42.9%)" give "Retransmisiones TCP elevadas". Null when too little is common.
 */
export function commonTitle(titles: readonly string[]): string | null {
  if (titles.length === 0) return null
  if (titles.every((title) => title === titles[0])) return titles[0]
  const rows = titles.map((title) => title.replace(/\s*\([^()]*(?:\([^()]*\)[^()]*)*\)/g, '').trim().split(/\s+/))
  const shortest = Math.min(...rows.map((row) => row.length))
  let start = 0
  while (start < shortest && rows.every((row) => row[start] === rows[0][start])) start += 1
  let end = 0
  while (end < shortest - start && rows.every((row) => row.at(-1 - end) === rows[0].at(-1 - end))) end += 1
  const head = rows[0].slice(0, start)
  let tail = end > 0 ? rows[0].slice(-end) : []
  // "renegociado 3 veces": the ending belongs to a number that is gone.
  if (tail.length < 2 || rows.some((row) => /^\d+(?:[.,]\d+)?$/.test(row.at(-1 - end) ?? ''))) tail = []
  while (head.length > 0 && LINKING.has(bareWord(head[head.length - 1]).toLowerCase())) head.pop()
  const text = bareWord([...head, ...tail].join(' '))
  if (head.length + tail.length < 2) return null
  return text.charAt(0).toUpperCase() + text.slice(1)
}

const MAX_TEXT = 160
const MAX_LIST = 6

const clip = (text: string): string => (text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT - 1)}…` : text)

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : String(Math.round(value * 100) / 100)
  if (typeof value === 'string') return clip(value)
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (Array.isArray(value)) {
    const shown = value.slice(0, MAX_LIST).map(formatValue).join(', ')
    return value.length > MAX_LIST ? `${shown} (+${value.length - MAX_LIST})` : shown
  }
  if (typeof value === 'object') {
    return clip(Object.entries(value as Record<string, unknown>)
      .map(([key, inner]) => `${key}=${formatValue(inner)}`)
      .join(' '))
  }
  return clip(String(value))
}

/**
 * Evidence as key/value text rows for the technical view. Values are plain
 * strings (the UI renders them as text nodes), long ones are clipped and long
 * lists are cut with a "(+N)" count.
 */
export function evidenceRows(evidence: Record<string, unknown>): { key: string; value: string }[] {
  return Object.entries(evidence).map(([key, value]) => ({ key, value: formatValue(value) }))
}
