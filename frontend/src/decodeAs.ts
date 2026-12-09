// "Decode As" rules sent with the upload: a service on an unusual port
// (RADIUS on 11812, HTTP on 8081) is dissected as that protocol, so its
// detectors see it. The backend validates the same shape again
// (backend/app/decode_as.py) and keeps the same protocol lists; a test there
// compares both.

export type DecodeLayer = 'tcp' | 'udp'

export const DECODE_AS_PROTOCOLS: Record<DecodeLayer, readonly string[]> = {
  tcp: ['http', 'http2', 'tls', 'ssh', 'ftp', 'smtp', 'imap', 'pop', 'ldap', 'kerberos', 'sip', 'dns', 'nbss', 'mqtt', 'rtsp', 'diameter', 'mysql', 'pgsql', 'tds', 'telnet', 'bgp', 'syslog', 'openvpn'],
  udp: ['dns', 'radius', 'sip', 'kerberos', 'snmp', 'syslog', 'ntp', 'tftp', 'dhcp', 'quic', 'diameter', 'openvpn', 'stun', 'rtp'],
}

/** Same cap as MAX_DECODE_AS_RULES in the backend's default configuration. */
export const MAX_DECODE_AS_RULES = 8

/** Labels for the select: the tshark names are not always what people search for. */
const LABELS: Record<string, string> = {
  nbss: 'SMB (nbss)',
  pop: 'POP3',
  pgsql: 'PostgreSQL',
  tds: 'SQL Server (tds)',
  http2: 'HTTP/2',
}

export function protocolLabel(proto: string): string {
  return LABELS[proto] ?? proto.toUpperCase()
}

export interface DecodeRuleDraft {
  layer: DecodeLayer
  port: string
  proto: string
}

/** The rule in tshark form, or null when the draft is incomplete or invalid. */
export function ruleFromDraft(draft: DecodeRuleDraft): string | null {
  const text = draft.port.trim()
  if (!/^[0-9]{1,5}$/.test(text)) return null
  const port = Number(text)
  if (port < 1 || port > 65535) return null
  if (!DECODE_AS_PROTOCOLS[draft.layer].includes(draft.proto)) return null
  return `${draft.layer}.port==${port},${draft.proto}`
}

export const EMPTY_DRAFT: DecodeRuleDraft = { layer: 'tcp', port: '', proto: 'http' }

export type DraftProblem = 'port' | 'duplicate' | null

/** Rules ready to send, plus the problem of each draft (same order). */
export function collectRules(drafts: DecodeRuleDraft[]): { rules: string[]; problems: DraftProblem[] } {
  const rules: string[] = []
  const ports = new Set<string>()
  const problems = drafts.map((draft): DraftProblem => {
    if (!draft.port.trim()) return null // an empty row is ignored
    const rule = ruleFromDraft(draft)
    if (!rule) return 'port'
    const key = rule.split(',')[0]
    if (ports.has(key)) return 'duplicate'
    ports.add(key)
    rules.push(rule)
    return null
  })
  return { rules: rules.slice(0, MAX_DECODE_AS_RULES), problems }
}

/** "TCP 8081 → HTTP" for a canonical rule (as the backend returns it). */
export function describeRule(rule: string): string {
  const match = /^(tcp|udp)\.port==(\d+),([a-z0-9]+)$/.exec(rule)
  if (!match) return rule
  return `${match[1].toUpperCase()} ${match[2]} → ${protocolLabel(match[3])}`
}
