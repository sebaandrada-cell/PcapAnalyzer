// Firewall logs (FortiGate key=value, Palo Alto CSV) read in the browser:
// what the firewall denied, reset, left unanswered or blocked as a threat,
// IPsec tunnels that failed, and which conversations of the capture those log
// lines talk about. The log text never leaves the page. Pure module:
// `node --test src/firewallLogs.test.ts`.
//
// Formats follow FortiOS 6.4-7.x traffic/utm/event logs and the PAN-OS 10/11
// syslog field order (and the CSV the web interface exports, by header name).
import type { AnalysisResult } from './api.ts'

export type LogFormat = 'fortigate' | 'paloalto'
export type LogKind = 'traffic' | 'threat' | 'vpn' | 'other'
export type LogAction = 'allow' | 'deny' | 'reset' | 'timeout' | 'close' | 'blocked' | 'other'

export interface LogEntry {
  kind: LogKind
  /** Epoch seconds, or null when the line has no usable time. */
  time: number | null
  /** False when the time has no time zone (Palo Alto logs use the device's local time). */
  zoned: boolean
  proto: number | null
  src: string | null
  sport: number | null
  dst: string | null
  dport: number | null
  natSrc: string | null
  natSport: number | null
  natDst: string | null
  natDport: number | null
  action: LogAction
  rawAction: string
  rule: string | null
  /** The firewall's own "this rule is the default/implicit one" signal. */
  implicit: boolean
  endReason: string | null
  /** Packets received from the server side, when the log says. */
  rcvdPackets: number | null
  /** Threat/URL/app name, VPN tunnel name or event text (untrusted, rendered as text). */
  detail: string | null
  subtype: string | null
  peer: string | null
}

export interface ParsedLogs {
  format: LogFormat | null
  entries: LogEntry[]
  /** Non-empty lines that were not log lines of the detected format. */
  skipped: number
  truncated: boolean
}

export const MAX_LOG_CHARS = 30_000_000
export const MAX_LOG_LINES = 300_000

const PROTO_BY_NAME: Record<string, number> = { icmp: 1, tcp: 6, udp: 17, gre: 47, esp: 50, ipv6_icmp: 58, icmp6: 58 }
const PROTO_NAME: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6' }
export const protoName = (proto: number | null): string => (proto === null ? '?' : PROTO_NAME[proto] ?? String(proto))

const intOrNull = (value: string | undefined): number | null => {
  if (value === undefined || value === '') return null
  const n = Number(value)
  return Number.isFinite(n) ? n : null
}
const textOrNull = (value: string | undefined): string | null => {
  const text = value?.trim()
  return text ? text.slice(0, 200) : null
}
const ipOrNull = (value: string | undefined): string | null => {
  const text = value?.trim()
  if (!text || text === '0.0.0.0' || text === '::') return null
  return /^[0-9a-fA-F:.]+$/.test(text) ? text.toLowerCase() : null
}
const protoOf = (value: string | undefined): number | null => {
  if (value === undefined) return null
  const lower = value.trim().toLowerCase()
  return /^\d+$/.test(lower) ? Number(lower) : PROTO_BY_NAME[lower] ?? null
}

export function detectFormat(text: string): LogFormat | null {
  const sample = text.slice(0, 200_000)
  if (/\b(logid|devid)="?[\w-]+"?.*\btype="?(traffic|utm|event)\b/.test(sample)) return 'fortigate'
  if (/,(TRAFFIC|THREAT|SYSTEM),/.test(sample)) return 'paloalto'
  if (/^"?(Domain|Receive Time)"?,/im.test(sample) && /Destination [Aa]ddress/.test(sample)) return 'paloalto'
  return null
}

export function parseLogs(input: string): ParsedLogs {
  const truncated = input.length > MAX_LOG_CHARS
  const text = truncated ? input.slice(0, MAX_LOG_CHARS) : input
  const format = detectFormat(text)
  const lines = text.split(/\r?\n/)
  const limited = lines.length > MAX_LOG_LINES
  const kept = limited ? lines.slice(0, MAX_LOG_LINES) : lines
  if (format === null) return { format, entries: [], skipped: kept.filter((l) => l.trim()).length, truncated: truncated || limited }
  const { entries, skipped } = format === 'fortigate' ? parseFortigate(kept) : parsePaloAlto(kept)
  return { format, entries, skipped, truncated: truncated || limited }
}

// ---------------------------------------------------------------- FortiGate

const KV = /([A-Za-z_][\w-]*)=("(?:[^"\\]|\\.)*"|[^\s"]*)/g

export function fortigateFields(line: string): Record<string, string> {
  const fields: Record<string, string> = {}
  for (const m of line.matchAll(KV)) {
    const raw = m[2]
    fields[m[1]] = raw.startsWith('"') ? raw.slice(1, -1).replace(/\\"/g, '"') : raw
  }
  return fields
}

function fortigateTime(f: Record<string, string>): { time: number | null; zoned: boolean } {
  const event = f['eventtime']
  if (event && /^\d{10,19}$/.test(event)) {
    // Seconds, milliseconds, microseconds or nanoseconds depending on the FortiOS version.
    const digits = event.length
    const scale = digits >= 19 ? 1e9 : digits >= 16 ? 1e6 : digits >= 13 ? 1e3 : 1
    return { time: Number(event) / scale, zoned: true }
  }
  const date = f['date']
  const time = f['time']
  if (date && time && /^\d{4}-\d{2}-\d{2}$/.test(date) && /^\d{2}:\d{2}:\d{2}$/.test(time)) {
    const tz = f['tz']
    const zone = tz && /^[+-]\d{4}$/.test(tz) ? `${tz.slice(0, 3)}:${tz.slice(3)}` : null
    const ms = Date.parse(`${date}T${time}${zone ?? 'Z'}`)
    return Number.isFinite(ms) ? { time: ms / 1000, zoned: zone !== null } : { time: null, zoned: false }
  }
  return { time: null, zoned: false }
}

function fortigateAction(f: Record<string, string>): LogAction {
  const action = (f['action'] ?? '').toLowerCase()
  if (action === 'accept' || action === 'start' || action === 'passthrough' || action === 'pass') return 'allow'
  if (action === 'deny') return 'deny'
  if (action === 'server-rst' || action === 'client-rst') return 'reset'
  if (action === 'timeout') return 'timeout'
  if (action === 'close') return 'close'
  if (action === 'blocked' || action === 'dropped' || action === 'block' || action === 'reset') return 'blocked'
  return 'other'
}

function parseFortigate(lines: string[]): { entries: LogEntry[]; skipped: number } {
  const entries: LogEntry[] = []
  let skipped = 0
  for (const line of lines) {
    if (!line.trim()) continue
    const f = fortigateFields(line)
    const type = (f['type'] ?? '').toLowerCase()
    if (!type) {
      skipped++
      continue
    }
    const subtype = textOrNull(f['subtype'])
    const kind: LogKind = type === 'traffic' ? 'traffic' : type === 'utm' ? 'threat'
      : type === 'event' && (subtype === 'vpn' || f['vpntunnel'] !== undefined) ? 'vpn' : 'other'
    const { time, zoned } = fortigateTime(f)
    const policy = textOrNull(f['policyid'])
    // SNAT: transip/transport; DNAT: tranip/tranport (FortiOS field names).
    entries.push({
      kind, time, zoned,
      proto: protoOf(f['proto']),
      src: ipOrNull(f['srcip']), sport: intOrNull(f['srcport']),
      dst: ipOrNull(f['dstip']), dport: intOrNull(f['dstport']),
      natSrc: ipOrNull(f['transip']), natSport: intOrNull(f['transport']),
      natDst: ipOrNull(f['tranip']), natDport: intOrNull(f['tranport']),
      action: fortigateAction(f),
      rawAction: textOrNull(f['action']) ?? textOrNull(f['status']) ?? '',
      rule: policy,
      implicit: policy === '0',
      endReason: kind === 'vpn' ? textOrNull(f['status']) : null,
      rcvdPackets: intOrNull(f['rcvdpkt']),
      detail: kind === 'threat'
        ? textOrNull(f['attack'] ?? f['virus'] ?? f['catdesc'] ?? f['app'] ?? f['msg'])
        : kind === 'vpn' ? textOrNull(f['vpntunnel'] ?? f['msg']) : textOrNull(f['app'] ?? f['service']),
      subtype,
      peer: ipOrNull(f['remip']),
    })
  }
  return { entries, skipped }
}

// ---------------------------------------------------------------- Palo Alto

/** Splits one CSV line (double quotes, doubled quotes inside). */
export function csvFields(line: string): string[] {
  const out: string[] = []
  let current = ''
  let quoted = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') { current += '"'; i++ }
      else if (c === '"') quoted = false
      else current += c
    } else if (c === '"') quoted = true
    else if (c === ',') { out.push(current); current = '' }
    else current += c
  }
  out.push(current)
  return out
}

function panTime(value: string | undefined): { time: number | null; zoned: boolean } {
  const m = value?.trim().match(/^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2})$/)
  if (!m) return { time: null, zoned: false }
  // Device local time without a zone: read as UTC and flagged as not zoned.
  return { time: Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000, zoned: false }
}

function panAction(action: string, kind: LogKind): LogAction {
  const a = action.toLowerCase()
  if (a === 'allow' || a === 'alert') return 'allow'
  if (kind === 'threat' && a !== 'allow') return a.startsWith('block') || a.startsWith('reset') || a === 'drop' || a === 'deny' || a === 'sinkhole' ? 'blocked' : 'other'
  if (a === 'deny' || a === 'drop' || a === 'drop-icmp' || a === 'drop-all-packets') return 'deny'
  if (a.startsWith('reset')) return 'reset'
  return 'other'
}

// Syslog field positions (PAN-OS 10/11), counted from the FUTURE_USE field before Receive Time.
const PAN = {
  type: 3, subtype: 4, time: 6, src: 7, dst: 8, natSrc: 9, natDst: 10, rule: 11, app: 14,
  sport: 24, dport: 25, natSport: 26, natDport: 27, proto: 29, action: 30,
  trafficEndReason: 46, trafficPktsRcvd: 45, threatName: 32,
  sysEvent: 8, sysModule: 12, sysSeverity: 13, sysDescription: 14,
} as const

function panEntry(get: (key: string) => string | undefined): LogEntry | null {
  const type = (get('type') ?? '').toUpperCase()
  if (type !== 'TRAFFIC' && type !== 'THREAT' && type !== 'SYSTEM') return null
  const subtype = textOrNull(get('subtype'))
  const { time, zoned } = panTime(get('time'))
  if (type === 'SYSTEM') {
    const sub = (subtype ?? '').toLowerCase()
    const vpn = sub === 'vpn' || sub === 'globalprotect'
    return {
      kind: vpn ? 'vpn' : 'other', time, zoned, proto: null, src: null, sport: null, dst: null, dport: null,
      natSrc: null, natSport: null, natDst: null, natDport: null,
      action: 'other', rawAction: textOrNull(get('sysEvent')) ?? '', rule: null, implicit: false,
      endReason: textOrNull(get('sysSeverity')), rcvdPackets: null,
      detail: textOrNull(get('sysDescription')), subtype, peer: null,
    }
  }
  const kind: LogKind = type === 'THREAT' ? 'threat' : 'traffic'
  const rule = textOrNull(get('rule'))
  const rawAction = textOrNull(get('action')) ?? ''
  return {
    kind, time, zoned,
    proto: protoOf(get('proto')),
    src: ipOrNull(get('src')), sport: intOrNull(get('sport')),
    dst: ipOrNull(get('dst')), dport: intOrNull(get('dport')),
    natSrc: ipOrNull(get('natSrc')), natSport: intOrNull(get('natSport')) || null,
    natDst: ipOrNull(get('natDst')), natDport: intOrNull(get('natDport')) || null,
    action: panAction(rawAction, kind),
    rawAction,
    rule,
    implicit: rule !== null && /^(intrazone|interzone)-default$/i.test(rule),
    endReason: kind === 'traffic' ? textOrNull(get('endReason')) : null,
    rcvdPackets: kind === 'traffic' ? intOrNull(get('pktsRcvd')) : null,
    detail: kind === 'threat' ? textOrNull(get('threatName')) : textOrNull(get('app')),
    subtype,
    peer: null,
  }
}

// Header names of the CSV exported from the web interface (normalized: lower case, letters and digits only).
const PAN_HEADERS: Record<string, string> = {
  type: 'type', threatcontenttype: 'subtype', receivetime: 'time', generatetime: 'time',
  sourceaddress: 'src', destinationaddress: 'dst', natsourceip: 'natSrc', natdestinationip: 'natDst',
  rule: 'rule', application: 'app', sourceport: 'sport', destinationport: 'dport',
  natsourceport: 'natSport', natdestinationport: 'natDport', ipprotocol: 'proto', action: 'action',
  sessionendreason: 'endReason', packetsreceived: 'pktsRcvd', threatcontentname: 'threatName',
  name: 'threatName', eventid: 'sysEvent', severity: 'sysSeverity', description: 'sysDescription',
}

function parsePaloAlto(lines: string[]): { entries: LogEntry[]; skipped: number } {
  const entries: LogEntry[] = []
  let skipped = 0
  let header: Record<string, number> | null = null
  for (const line of lines) {
    if (!line.trim()) continue
    const fields = csvFields(line)
    if (header === null && fields.some((f) => /^receive time$/i.test(f.trim()))) {
      header = {}
      fields.forEach((name, index) => {
        const key = PAN_HEADERS[name.toLowerCase().replace(/[^a-z0-9]/g, '')]
        if (key && header![key] === undefined) header![key] = index
      })
      continue
    }
    let entry: LogEntry | null = null
    if (header) {
      const map = header
      entry = panEntry((key) => (map[key] === undefined ? undefined : fields[map[key]]))
    } else {
      const typeIndex = fields.findIndex((f, i) => i >= 3 && (f === 'TRAFFIC' || f === 'THREAT' || f === 'SYSTEM'))
      if (typeIndex >= 0) {
        const offset = typeIndex - PAN.type
        const at = (pos: number) => fields[pos + offset]
        const isSystem = fields[typeIndex] === 'SYSTEM'
        entry = panEntry((key) => {
          switch (key) {
            case 'endReason': return at(PAN.trafficEndReason)
            case 'pktsRcvd': return at(PAN.trafficPktsRcvd)
            case 'threatName': return at(PAN.threatName)
            case 'sysEvent': return isSystem ? at(PAN.sysEvent) : undefined
            case 'sysSeverity': return isSystem ? at(PAN.sysSeverity) : undefined
            case 'sysDescription': return isSystem ? at(PAN.sysDescription) : undefined
            default: {
              const pos = (PAN as Record<string, number>)[key]
              return pos === undefined ? undefined : at(pos)
            }
          }
        })
      }
    }
    if (entry) entries.push(entry)
    else skipped++
  }
  return { entries, skipped }
}

// ---------------------------------------------------------------- findings

export type LogFindingCode = 'implicitDeny' | 'ruleDeny' | 'reset' | 'noReply' | 'threat' | 'vpnFailure'

export interface LogFinding {
  code: LogFindingCode
  severity: 'critical' | 'warning' | 'info'
  count: number
  proto: number | null
  dst: string | null
  dport: number | null
  rule: string | null
  /** Distinct source IPs (first 10). */
  sources: string[]
  /** Reset side, threat category, tunnel name or event text. */
  detail: string | null
  firstTime: number | null
  lastTime: number | null
  /** Indexes in ParsedLogs.entries (first 50), used to correlate with the capture. */
  entryIndexes: number[]
}

const MAX_FINDINGS = 40

const noReplyReason = (reason: string | null): boolean =>
  reason !== null && /^(aged-out|n\/a|unknown)$/i.test(reason)

function classify(entry: LogEntry): { code: LogFindingCode; detail: string | null } | null {
  if (entry.kind === 'vpn') {
    const text = `${entry.rawAction} ${entry.endReason ?? ''} ${entry.detail ?? ''}`.toLowerCase()
    if (/error|fail|down|timeout|mismatch|no proposal|reject/.test(text)) return { code: 'vpnFailure', detail: entry.detail }
    return null
  }
  if (entry.kind === 'threat') {
    return entry.action === 'blocked' ? { code: 'threat', detail: [entry.subtype, entry.detail].filter(Boolean).join(': ') || null } : null
  }
  if (entry.kind !== 'traffic') return null
  if (entry.action === 'deny') return { code: entry.implicit ? 'implicitDeny' : 'ruleDeny', detail: null }
  const reason = entry.endReason?.toLowerCase() ?? ''
  if (entry.action === 'reset' || reason.startsWith('tcp-rst-from')) {
    const side = entry.rawAction === 'client-rst' || reason === 'tcp-rst-from-client' ? 'client' : 'server'
    return { code: 'reset', detail: side }
  }
  // TCP sessions that ended without a single packet back: nobody answered behind the firewall.
  if (entry.proto === 6 && entry.rcvdPackets === 0 && (entry.action === 'timeout' || entry.action === 'close' || entry.action === 'allow' || noReplyReason(entry.endReason))) {
    return { code: 'noReply', detail: null }
  }
  return null
}

const SEVERITY: Record<LogFindingCode, LogFinding['severity']> = {
  implicitDeny: 'critical', ruleDeny: 'critical', noReply: 'critical', reset: 'warning', threat: 'warning', vpnFailure: 'critical',
}
const RANK = { critical: 0, warning: 1, info: 2 }

export function logFindings(entries: LogEntry[]): LogFinding[] {
  const groups = new Map<string, LogFinding>()
  entries.forEach((entry, index) => {
    const hit = classify(entry)
    if (!hit) return
    const dst = entry.kind === 'vpn' ? entry.peer : entry.dst
    const key = [hit.code, entry.proto, dst, entry.dport, entry.kind === 'traffic' ? entry.rule : null, hit.detail].join('|')
    let group = groups.get(key)
    if (!group) {
      group = {
        code: hit.code, severity: SEVERITY[hit.code], count: 0, proto: entry.proto, dst, dport: entry.dport,
        rule: entry.rule, sources: [], detail: hit.detail, firstTime: null, lastTime: null, entryIndexes: [],
      }
      groups.set(key, group)
    }
    group.count++
    if (entry.src && group.sources.length < 10 && !group.sources.includes(entry.src)) group.sources.push(entry.src)
    if (entry.time !== null) {
      group.firstTime = group.firstTime === null ? entry.time : Math.min(group.firstTime, entry.time)
      group.lastTime = group.lastTime === null ? entry.time : Math.max(group.lastTime, entry.time)
    }
    if (group.entryIndexes.length < 50) group.entryIndexes.push(index)
  })
  return [...groups.values()]
    .sort((a, b) => RANK[a.severity] - RANK[b.severity] || b.count - a.count)
    .slice(0, MAX_FINDINGS)
}

// ---------------------------------------------------------------- correlation with the capture

export interface CaptureMatch {
  proto: 'tcp' | 'udp'
  streamId: number
  label: string
  /** Log entries of this conversation, by normalized action. */
  actions: Partial<Record<LogAction, number>>
  rules: string[]
  /** True when the 5-tuple matched only through the NAT fields of the log. */
  viaNat: boolean
}

export interface Correlation {
  matches: CaptureMatch[]
  /** Log entries with a time zone inside the capture window (±2 min), or null when no entry has a zone. */
  inWindow: number | null
  zoned: number
}

type Tuple = string
const tuple = (proto: number, a: string, ap: number, b: string, bp: number): Tuple => `${proto}|${a}|${ap}|${b}|${bp}`

/** Which capture conversations the log talks about (same 5-tuple, either side of the NAT, either direction). */
export function correlate(entries: LogEntry[], result: Pick<AnalysisResult, 'conversations' | 'summary'>): Correlation {
  const index = new Map<Tuple, { proto: 'tcp' | 'udp'; streamId: number; label: string }>()
  for (const [protoName, protoNumber, list] of [
    ['tcp', 6, result.conversations.tcp],
    ['udp', 17, result.conversations.udp],
  ] as const) {
    for (const conv of list) {
      const value = { proto: protoName, streamId: conv.stream_id, label: `${conv.src}:${conv.src_port} → ${conv.dst}:${conv.dst_port}` }
      index.set(tuple(protoNumber, conv.src.toLowerCase(), conv.src_port, conv.dst.toLowerCase(), conv.dst_port), value)
      index.set(tuple(protoNumber, conv.dst.toLowerCase(), conv.dst_port, conv.src.toLowerCase(), conv.src_port), value)
    }
  }
  const matches = new Map<string, CaptureMatch>()
  const start = result.summary.start_time_epoch
  const end = result.summary.end_time_epoch
  let inWindow = 0
  let zoned = 0
  for (const entry of entries) {
    if (entry.zoned && entry.time !== null) {
      zoned++
      if (start !== null && end !== null && entry.time >= start - 120 && entry.time <= end + 120) inWindow++
    }
    if (entry.kind !== 'traffic' || (entry.proto !== 6 && entry.proto !== 17) || entry.src === null || entry.dst === null
      || entry.sport === null || entry.dport === null) continue
    const candidates: [Tuple, boolean][] = [[tuple(entry.proto, entry.src, entry.sport, entry.dst, entry.dport), false]]
    const natSrc = entry.natSrc ?? entry.src
    const natSport = entry.natSport ?? entry.sport
    const natDst = entry.natDst ?? entry.dst
    const natDport = entry.natDport ?? entry.dport
    if (natSrc !== entry.src || natSport !== entry.sport || natDst !== entry.dst || natDport !== entry.dport) {
      candidates.push([tuple(entry.proto, natSrc, natSport, natDst, natDport), true])
      candidates.push([tuple(entry.proto, entry.src, entry.sport, natDst, natDport), true])
      candidates.push([tuple(entry.proto, natSrc, natSport, entry.dst, entry.dport), true])
    }
    for (const [key, viaNat] of candidates) {
      const conv = index.get(key)
      if (!conv) continue
      const id = `${conv.proto}:${conv.streamId}`
      const match = matches.get(id) ?? { ...conv, actions: {}, rules: [], viaNat }
      match.actions[entry.action] = (match.actions[entry.action] ?? 0) + 1
      if (entry.rule && !match.rules.includes(entry.rule) && match.rules.length < 5) match.rules.push(entry.rule)
      match.viaNat = match.viaNat && viaNat
      matches.set(id, match)
      break
    }
  }
  const blocking = (m: CaptureMatch) => (m.actions.deny ?? 0) + (m.actions.reset ?? 0) + (m.actions.blocked ?? 0)
  return {
    matches: [...matches.values()].sort((a, b) => blocking(b) - blocking(a) || a.streamId - b.streamId),
    inWindow: zoned > 0 ? inWindow : null,
    zoned,
  }
}

export const LOG_FINDING_CODES: LogFindingCode[] = ['implicitDeny', 'ruleDeny', 'reset', 'noReply', 'threat', 'vpnFailure']
