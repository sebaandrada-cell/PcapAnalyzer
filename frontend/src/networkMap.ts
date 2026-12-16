// Network map of the capture: the captured host, the switch port it hangs from
// (LLDP/CDP), the gateway, and the peers it talks to most, with the worst
// finding of each link. Pure module: `node --test src/networkMap.test.ts`.
import type { AnalysisResult, Issue, Severity } from './api.ts'
import { isPrivateIp } from './hostOutput.ts'

export interface MapPeer {
  ip: string
  /** Name from the capture's resolved names, if any (untrusted). */
  name: string | null
  internal: boolean
  bytes: number
  conversations: number
  /** Worst finding on the link host ↔ peer, or null. */
  severity: Severity | null
  issues: Issue[]
}

export interface NetworkMap {
  host: string
  hostName: string | null
  gateway: { ip: string; mac: string } | null
  switchPort: { name: string; port: string; vlan: number | null } | null
  peers: MapPeer[]
  /** Peers left out of the drawing. */
  hiddenPeers: number
}

export const MAP_MAX_PEERS = 8
const SEVERITY_RANK: Record<Severity, number> = { critical: 3, warning: 2, info: 1 }
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g

/** IPv4 addresses mentioned by a finding (conversation and evidence values). */
export function issueAddresses(issue: Issue): Set<string> {
  const found = new Set<string>()
  const scan = (text: string) => {
    for (const match of text.matchAll(IPV4)) found.add(match[0])
  }
  if (issue.conversation) scan(issue.conversation)
  for (const value of Object.values(issue.evidence)) {
    if (typeof value === 'string') scan(value)
  }
  return found
}

const worst = (a: Severity | null, b: Severity): Severity =>
  a === null || SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a

/** The captured host: the address in most conversations (a private one wins a tie). */
export function captureHost(result: AnalysisResult): string | null {
  const counts = new Map<string, number>()
  for (const conv of [...result.conversations.tcp, ...result.conversations.udp]) {
    for (const ip of [conv.src, conv.dst]) counts.set(ip, (counts.get(ip) ?? 0) + 1)
  }
  let best: string | null = null
  let bestCount = 0
  for (const [ip, count] of counts) {
    if (count > bestCount || (count === bestCount && best !== null && !isPrivateIp(best) && isPrivateIp(ip))) {
      best = ip
      bestCount = count
    }
  }
  return best ?? result.conversations.top_talkers[0]?.address ?? null
}

export function buildNetworkMap(result: AnalysisResult): NetworkMap | null {
  const host = captureHost(result)
  if (!host) return null
  const names = new Map((result.resolved_names ?? []).map((entry) => [entry.address, entry.name]))
  const peers = new Map<string, MapPeer>()
  const peer = (ip: string): MapPeer => {
    let entry = peers.get(ip)
    if (!entry) {
      entry = { ip, name: names.get(ip) ?? null, internal: isPrivateIp(ip), bytes: 0, conversations: 0, severity: null, issues: [] }
      peers.set(ip, entry)
    }
    return entry
  }
  for (const conv of [...result.conversations.tcp, ...result.conversations.udp]) {
    const other = conv.src === host ? conv.dst : conv.dst === host ? conv.src : null
    if (!other) continue
    const entry = peer(other)
    entry.bytes += conv.bytes
    entry.conversations += 1
  }
  for (const issue of result.issues) {
    const addresses = issueAddresses(issue)
    if (!addresses.has(host)) continue
    for (const ip of addresses) {
      if (ip === host) continue
      const entry = peer(ip)
      entry.severity = worst(entry.severity, issue.severity)
      entry.issues.push(issue)
    }
  }
  const gatewayIp = result.network_location?.gateway?.ip ?? null
  const ranked = [...peers.values()]
    .filter((entry) => entry.ip !== gatewayIp || entry.issues.length > 0)
    // Links with problems first, then the busiest ones.
    .sort((a, b) => (b.severity ? SEVERITY_RANK[b.severity] : 0) - (a.severity ? SEVERITY_RANK[a.severity] : 0)
      || b.bytes - a.bytes || a.ip.localeCompare(b.ip))
  const shown = ranked.slice(0, MAP_MAX_PEERS)
  const location = result.network_location
  const neighbor = location?.neighbors[0]
  return {
    host,
    hostName: names.get(host) ?? null,
    gateway: location?.gateway ? { ip: location.gateway.ip, mac: location.gateway.mac } : null,
    switchPort: neighbor ? { name: neighbor.name, port: neighbor.port, vlan: neighbor.vlan } : null,
    peers: shown,
    hiddenPeers: ranked.length - shown.length,
  }
}
