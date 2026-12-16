// Reads the text a technician pastes from a firewall CLI and explains it:
// FortiGate `diagnose debug flow`, Palo Alto `show counter global` and
// `test security-policy-match`, Cisco ASA/FTD `packet-tracer` and
// `show asp drop`. Everything runs in the browser: the pasted text never
// leaves the page. Pure module: `node --test src/firewallOutput.test.ts`.
//
// Also: FortiGate `diagnose sniffer packet` hex (converted to pcap, see
// fortiSniffer.ts), Palo Alto `show session id`, and host commands (see hostOutput.ts).
//
// Findings carry an i18n key (`fwOutput.finding.<code>`) plus parameters taken
// from the text; the UI renders them as text nodes, never as HTML.

import { looksLikeSniffer, parseSniffer, type SnifferParse } from './fortiSniffer.ts'
import { detectHostKinds, parseHostOutput, type HostKind } from './hostOutput.ts'

export type OutputKind =
  | HostKind
  | 'fortigate_sniffer'
  | 'paloalto_session'
  | 'fortigate_flow'
  | 'paloalto_counters'
  | 'paloalto_policy_match'
  | 'asa_packet_tracer'
  | 'asa_asp_drop'

export type FindingSeverity = 'critical' | 'warning' | 'info'

export interface Finding {
  /** i18n code under fwOutput.finding.<code> (title, what, fix). */
  code: string
  severity: FindingSeverity
  params: Record<string, string | number>
  /** The line of the output this finding comes from, shown as evidence. */
  line: string
}

/** One packet followed through the firewall (a FortiGate trace or an ASA packet-tracer run). */
export interface Trace {
  id: string
  /** Packet description, when the output names it. */
  proto: string | null
  src: string | null
  dst: string | null
  ingress: string | null
  egress: string | null
  /** dropped: the firewall discards it; allowed: it goes through; unknown: the output does not say. */
  verdict: 'dropped' | 'allowed' | 'unknown'
  /** How many traces had the same packet description and outcome (retransmissions). */
  repeats: number
  steps: string[]
  findings: Finding[]
}

export interface ParsedOutput {
  kind: OutputKind | null
  traces: Trace[]
  /** Findings that do not belong to a single packet (counters, drop tables, policy lookups). */
  findings: Finding[]
  /** Other host outputs found in the same paste (ipconfig and route print together, for example). */
  also: OutputKind[]
  /** Packets read from a FortiGate sniffer paste. */
  sniffer?: SnifferParse
}

/** Larger pastes are cut: the outputs this reads are a few hundred lines. */
export const MAX_OUTPUT_CHARS = 2_000_000

const PROTO_NAMES: Record<string, string> = { '1': 'ICMP', '6': 'TCP', '17': 'UDP', '47': 'GRE', '50': 'ESP', '58': 'ICMPv6' }

const clipLine = (line: string): string => {
  const trimmed = line.trim()
  return trimmed.length > 300 ? `${trimmed.slice(0, 299)}…` : trimmed
}

/** Which CLI output the text looks like, or null. */
export function detectKind(text: string): OutputKind | null {
  if (looksLikeSniffer(text)) return 'fortigate_sniffer'
  if (/^\s*c2s flow:/m.test(text) && /^\s*s2c flow:/m.test(text)) return 'paloalto_session'
  if (/trace_id=\d+.*msg="/.test(text)) return 'fortigate_flow'
  if (/^Phase:\s*\d+/m.test(text) && /^Result:/m.test(text)) return 'asa_packet_tracer'
  if (/^(Frame|Flow) drop:/m.test(text)) return 'asa_asp_drop'
  if (/^\s*name\s+value\s+rate\s+severity\s+category\s+aspect\s+description/m.test(text)
    || /^\S+\s+\d+\s+\d+\s+(drop|info|warn|error)\s+\S+\s+\S+\s+\S/m.test(text)) return 'paloalto_counters'
  if (/^\s*"?[^"\n]+;\s*index:\s*\d+"?\s*\{/m.test(text) || /\baction\s+(allow|deny|drop|reset-\w+);/.test(text)) {
    return 'paloalto_policy_match'
  }
  return detectHostKinds(text)[0] ?? null
}

export function parseFirewallOutput(input: string): ParsedOutput {
  const text = input.length > MAX_OUTPUT_CHARS ? input.slice(0, MAX_OUTPUT_CHARS) : input
  const kind = detectKind(text)
  const none = { traces: [] as Trace[], findings: [] as Finding[], also: [] as OutputKind[] }
  switch (kind) {
    case null:
      return { kind: null, ...none }
    case 'fortigate_sniffer':
      return { kind, ...none, sniffer: parseSniffer(text) }
    case 'paloalto_session':
      return { kind, ...none, findings: parsePaloAltoSession(text) }
    case 'fortigate_flow':
      return { kind, ...none, traces: parseFortigateFlow(text) }
    case 'asa_packet_tracer':
      return { kind, ...none, traces: [parseAsaPacketTracer(text)] }
    case 'asa_asp_drop':
      return { kind, ...none, findings: parseAsaAspDrop(text) }
    case 'paloalto_counters':
      return { kind, ...none, findings: parsePaloAltoCounters(text) }
    case 'paloalto_policy_match':
      return { kind, ...none, findings: parsePaloAltoPolicyMatch(text) }
    default: {
      const kinds = detectHostKinds(text)
      return { kind, ...none, findings: parseHostOutput(text, kinds), also: kinds.slice(1) }
    }
  }
}

// ---------------------------------------------------------------- Palo Alto show session id

/** `show session id <n>`: who talks to whom, which rule, NAT, and whether anything came back. */
export function parsePaloAltoSession(text: string): Finding[] {
  const lines = text.split(/\r?\n/)
  const flows: Record<string, Record<string, string>> = {}
  const info: Record<string, { value: string; line: string }> = {}
  let flow: string | null = null
  for (const line of lines) {
    const head = line.match(/^\s*(c2s|s2c) flow:/)
    if (head) {
      flow = head[1]
      flows[flow] = {}
      continue
    }
    const kv = line.match(/^\s*([a-z0-9 /()-]+?)\s*:\s*(.+?)\s*$/i)
    if (!kv) continue
    const key = kv[1].trim().toLowerCase()
    if (flow && /^(?: {12,}|\t\t)/.test(line)) {
      // "sport: 51234   dport: 445" and "state: ACTIVE   type: FLOW" share a line.
      for (const pair of line.trim().split(/\s{2,}(?=[a-z ]+:)/i)) {
        const m = pair.match(/^([a-z ]+?)\s*:\s*(.*)$/i)
        if (m) flows[flow][m[1].trim().toLowerCase()] = m[2].trim().slice(0, 100)
      }
      continue
    }
    flow = null
    info[key] = { value: kv[2].slice(0, 120), line }
  }
  const c2s = flows.c2s ?? {}
  const s2c = flows.s2c ?? {}
  const strip = (v: string | undefined) => (v ?? '?').replace(/\s*\[.*\]$/, '')
  const src = strip(c2s.source)
  const dst = strip(c2s.dst)
  const zoneOf = (v: string | undefined) => v?.match(/\[(.+)\]/)?.[1] ?? '?'
  const nat = strip(s2c.dst) !== src || strip(s2c.source) !== dst || (s2c.dport ?? c2s.sport) !== c2s.sport
  const params = {
    src, dst, sport: c2s.sport ?? '?', dport: c2s.dport ?? '?', proto: PROTO_NAMES[c2s.proto ?? ''] ?? c2s.proto ?? '?',
    fromZone: zoneOf(c2s.source), toZone: zoneOf(s2c.source),
    rule: info.rule?.value ?? '?', app: info.application?.value ?? '?',
    ingress: info['ingress interface']?.value ?? '?', egress: info['egress interface']?.value ?? '?',
    natText: nat ? `${strip(s2c.dst)}:${s2c.dport ?? '?'}` : '',
    end: info['end-reason']?.value ?? '',
  }
  const firstLine = lines.find((l) => /^\s*Session\s+\d+/.test(l)) ?? lines.find((l) => l.trim()) ?? ''
  const findings: Finding[] = [{ code: nat ? 'panSessionSummaryNat' : 'panSessionSummary', severity: 'info', params, line: clipLine(firstLine) }]
  const bytesBack = info['total byte count(s2c)']
  const bytesOut = info['total byte count(c2s)']
  if (bytesBack && Number(bytesBack.value) === 0 && bytesOut && Number(bytesOut.value) > 0) {
    findings.push({ code: 'panSessionNoReply', severity: 'critical', params, line: clipLine(bytesBack.line) })
  }
  if (/^(incomplete|insufficient-data)$/i.test(params.app)) {
    findings.push({ code: 'panSessionIncomplete', severity: 'warning', params, line: clipLine(info.application.line) })
  }
  const end = params.end.toLowerCase()
  if (end === 'policy-deny') findings.push({ code: 'panSessionDeny', severity: 'critical', params, line: clipLine(info['end-reason'].line) })
  else if (end.startsWith('tcp-rst-from')) {
    findings.push({ code: 'panSessionReset', severity: 'warning', params: { ...params, side: end.endsWith('server') ? 'server' : 'client' }, line: clipLine(info['end-reason'].line) })
  } else if (end === 'threat') findings.push({ code: 'panSessionThreat', severity: 'warning', params, line: clipLine(info['end-reason'].line) })
  return findings
}

// ---------------------------------------------------------------- FortiGate

interface FlowRule {
  re: RegExp
  code: string
  severity: FindingSeverity
  drop?: boolean
  allow?: boolean
  params?: (m: RegExpMatchArray) => Record<string, string | number>
}

// Checked in order against each trace message. Wording from FortiOS 6.x/7.x
// flow traces; anything with "drop" or "Denied" that is not listed here is
// still reported as a generic drop with the original line.
const FLOW_RULES: FlowRule[] = [
  {
    re: /Denied by forward policy check \(policy (\d+)\)/i,
    code: 'fgtPolicyDeny',
    severity: 'critical',
    drop: true,
    params: (m) => ({ policy: m[1] }),
  },
  { re: /reverse path check fail/i, code: 'fgtRpf', severity: 'critical', drop: true },
  {
    re: /iprope_in_check\(\) check failed on policy (\d+)/i,
    code: 'fgtLocalIn',
    severity: 'critical',
    drop: true,
    params: (m) => ({ policy: m[1] }),
  },
  { re: /no matching IPsec selector/i, code: 'fgtIpsecSelector', severity: 'critical', drop: true },
  { re: /Denied by quota check/i, code: 'fgtQuota', severity: 'critical', drop: true },
  { re: /Denied by endpoint check/i, code: 'fgtEndpoint', severity: 'critical', drop: true },
  { re: /no session matched/i, code: 'fgtNoSession', severity: 'warning', drop: true },
  {
    re: /Allowed by Policy-(\d+)/i,
    code: 'fgtAllowed',
    severity: 'info',
    allow: true,
    params: (m) => ({ policy: m[1] }),
  },
  { re: /Match policy routing id=(\d+)/i, code: 'fgtPbr', severity: 'info', params: (m) => ({ id: m[1] }) },
]

const FGT_LINE = /trace_id=(\d+)\b.*?msg="([^"]*)"/

function flowSummaryStep(msg: string): string | null {
  // Short, technician-readable version of the trace messages that move the packet along.
  let m = msg.match(/received a packet\(proto=(\d+), (.+?):(\d+)->(.+?):(\d+)\).*?from ([^\s.]+(?:\.\d+)?)\./)
  if (m) return `in:${m[6]}`
  m = msg.match(/find a route: .*?gw-(\S+) via (\S+)/)
  if (m) return `route:${m[2]}:${m[1]}`
  m = msg.match(/^allocate a new session-(\S+)/)
  if (m) return `session:new:${m[1].replace(/,$/, '')}`
  m = msg.match(/Find an existing session, id-(\S+?),\s*(original|reply) direction/)
  if (m) return `session:${m[2]}:${m[1]}`
  m = msg.match(/^(SNAT|DNAT) (\S+)->(\S+)/)
  if (m) return `nat:${m[1]}:${m[2]}->${m[3]}`
  m = msg.match(/enter IPsec interface-(\S+)/)
  if (m) return `ipsec:${m[1]}`
  m = msg.match(/encrypted, and send to (\S+)/)
  if (m) return `encrypted:${m[1]}`
  return null
}

export function parseFortigateFlow(text: string): Trace[] {
  const byId = new Map<string, { messages: { msg: string; line: string }[] }>()
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(FGT_LINE)
    if (!m) continue
    const entry = byId.get(m[1]) ?? { messages: [] }
    entry.messages.push({ msg: m[2], line })
    byId.set(m[1], entry)
  }

  const traces: Trace[] = []
  for (const [id, { messages }] of byId) {
    const trace: Trace = {
      id, proto: null, src: null, dst: null, ingress: null, egress: null,
      verdict: 'unknown', repeats: 1, steps: [], findings: [],
    }
    for (const { msg, line } of messages) {
      const received = msg.match(/received a packet\(proto=(\d+), (.+?):(\d+)->(.+?):(\d+)\).*?from ([^\s.]+(?:\.\d+)?)\./)
      if (received && trace.src === null) {
        trace.proto = PROTO_NAMES[received[1]] ?? `proto ${received[1]}`
        trace.src = `${received[2]}:${received[3]}`
        trace.dst = `${received[4]}:${received[5]}`
        trace.ingress = received[6]
      }
      const route = msg.match(/find a route: .*?via (\S+)/)
      if (route) trace.egress = route[1]
      const ipsec = msg.match(/enter IPsec interface-(\S+)/)
      if (ipsec) trace.egress = ipsec[1]
      const step = flowSummaryStep(msg)
      if (step) trace.steps.push(step)

      let matched = false
      for (const rule of FLOW_RULES) {
        const hit = msg.match(rule.re)
        if (!hit) continue
        matched = true
        const params = { ...(rule.params ? rule.params(hit) : {}) }
        // Policy 0 is FortiOS's implicit deny: no rule matched the packet.
        const code = rule.code === 'fgtPolicyDeny' && params.policy === '0' ? 'fgtImplicitDeny' : rule.code
        trace.findings.push({ code, severity: rule.severity, params, line: clipLine(line) })
        if (rule.drop) trace.verdict = 'dropped'
        else if (rule.allow && trace.verdict === 'unknown') trace.verdict = 'allowed'
        break
      }
      if (!matched && /\bdrop(ped)?\b|\bdenied\b/i.test(msg)) {
        trace.findings.push({ code: 'fgtOtherDrop', severity: 'warning', params: { message: msg }, line: clipLine(line) })
        trace.verdict = 'dropped'
      }
    }
    // An existing session in the reply direction means the packet is part of an allowed flow.
    if (trace.verdict === 'unknown' && trace.steps.some((s) => s.startsWith('session:original') || s.startsWith('session:reply'))) {
      trace.verdict = 'allowed'
    }
    traces.push(trace)
  }
  return mergeRepeats(traces)
}

/** Collapses traces of the same packet with the same outcome (retransmissions, retries). */
function mergeRepeats(traces: Trace[]): Trace[] {
  const merged: Trace[] = []
  const index = new Map<string, Trace>()
  for (const trace of traces) {
    const key = trace.src === null ? null
      : [trace.proto, trace.src, trace.dst, trace.verdict, trace.findings.map((f) => f.code).join(',')].join('|')
    const previous = key === null ? undefined : index.get(key)
    if (previous) {
      previous.repeats += 1
      continue
    }
    if (key !== null) index.set(key, trace)
    merged.push(trace)
  }
  return merged
}

// ---------------------------------------------------------------- Palo Alto

// Counters whose meaning is worth explaining beyond PAN-OS's own description.
const PAN_COUNTERS: Record<string, string> = {
  flow_policy_deny: 'panPolicyDeny',
  flow_fwd_l3_noroute: 'panNoRoute',
  flow_tcp_non_syn_drop: 'panNonSyn',
  flow_host_service_deny: 'panHostService',
}

export function parsePaloAltoCounters(text: string): Finding[] {
  const findings: Finding[] = []
  const row = /^(\S+)\s+(\d+)\s+(\d+)\s+(drop|info|warn|error)\s+(\S+)\s+(\S+)\s+(.+)$/
  for (const line of text.split(/\r?\n/)) {
    const m = line.trim().match(row)
    if (!m || m[4] !== 'drop' || Number(m[2]) === 0) continue
    const [, name, value, rate, , , , description] = m
    let code = PAN_COUNTERS[name] ?? (name.startsWith('flow_dos_') ? 'panDos' : 'panOtherDrop')
    if (code === 'panOtherDrop' && /mtu|fragment/i.test(name)) code = 'panMtu'
    findings.push({
      code,
      severity: code === 'panOtherDrop' ? 'warning' : 'critical',
      params: { counter: name, value: Number(value), rate: Number(rate), description: description.trim() },
      line: clipLine(line),
    })
  }
  return findings.sort((a, b) => Number(b.params.value) - Number(a.params.value))
}

export function parsePaloAltoPolicyMatch(text: string): Finding[] {
  const findings: Finding[] = []
  const header = /^\s*"?([^";{\n]+?)(?:;\s*index:\s*(\d+))?"?\s*\{/
  let current: { name: string; index: string; line: string } | null = null
  for (const line of text.split(/\r?\n/)) {
    const head = line.match(header)
    if (head) {
      current = { name: head[1].trim(), index: head[2] ?? '?', line }
      continue
    }
    const action = line.match(/^\s*action\s+([\w-]+);/)
    if (action && current) {
      const isDefault = /^(intrazone|interzone)-default$/i.test(current.name)
      const verdict = action[1].toLowerCase()
      const allowed = verdict === 'allow'
      const code = allowed ? 'panRuleAllow' : isDefault ? 'panDefaultDeny' : 'panRuleDeny'
      findings.push({
        code,
        severity: allowed ? 'info' : 'critical',
        params: { rule: current.name, index: current.index, action: verdict },
        line: clipLine(current.line),
      })
      current = null
    }
  }
  if (findings.length === 0 && /no (matching )?rule/i.test(text)) {
    findings.push({ code: 'panNoRuleMatch', severity: 'critical', params: {}, line: clipLine(text.split(/\r?\n/)[0] ?? '') })
  }
  return findings
}

// ---------------------------------------------------------------- Cisco ASA / FTD

// Drop reasons ASA prints as "(code) description"; the ones explained in i18n.
const ASA_DROP_CODES: Record<string, string> = {
  'acl-drop': 'asaAclDrop',
  'no-route': 'asaNoRoute',
  'rpf-violated': 'asaRpf',
  'tcp-not-syn': 'asaNonSyn',
  'no-adjacency': 'asaNoAdjacency',
  'nat-xlate-failed': 'asaNatFailed',
}

export function parseAsaPacketTracer(text: string): Trace {
  const trace: Trace = {
    id: 'packet-tracer', proto: null, src: null, dst: null, ingress: null, egress: null,
    verdict: 'unknown', repeats: 1, steps: [], findings: [],
  }
  const lines = text.split(/\r?\n/)
  let phase: { n: string; type: string; subtype: string; result: string; config: string[] } | null = null
  let inConfig = false
  const flush = () => {
    if (!phase) return
    trace.steps.push(`phase:${phase.n}:${phase.type}${phase.subtype ? `/${phase.subtype}` : ''}:${phase.result}`)
    if (/^DROP$/i.test(phase.result)) {
      const config = phase.config.filter((l) => l.trim()).slice(0, 4).join(' | ')
      trace.findings.push({
        code: /ACCESS-LIST/i.test(phase.type) ? 'asaAclPhase' : 'asaDropPhase',
        severity: 'critical',
        params: { phase: phase.n, type: phase.type, config: config || '—' },
        line: clipLine(`Phase: ${phase.n} Type: ${phase.type} Result: ${phase.result}`),
      })
    }
    phase = null
  }
  for (const raw of lines) {
    const line = raw.trimEnd()
    let m = line.match(/^Phase:\s*(\d+)/)
    if (m) {
      flush()
      phase = { n: m[1], type: '', subtype: '', result: '', config: [] }
      inConfig = false
      continue
    }
    if (phase) {
      if ((m = line.match(/^Type:\s*(.*)$/))) { phase.type = m[1].trim(); continue }
      if ((m = line.match(/^Subtype:\s*(.*)$/))) { phase.subtype = m[1].trim(); continue }
      if ((m = line.match(/^Result:\s*(\S+)/))) { phase.result = m[1].trim(); continue }
      if (/^Config:/.test(line)) { inConfig = true; continue }
      if (/^(Additional Information:|Elapsed time:)/.test(line)) { inConfig = false; continue }
      if (inConfig) { phase.config.push(line.trim()); continue }
    }
    if (/^Result:\s*$/.test(line)) { flush(); continue }
    if ((m = line.match(/^input-interface:\s*(.+)$/))) trace.ingress = m[1].trim()
    if ((m = line.match(/^output-interface:\s*(.+)$/))) trace.egress = m[1].trim()
    if ((m = line.match(/^Action:\s*(\w+)/))) {
      flush()
      trace.verdict = /drop/i.test(m[1]) ? 'dropped' : /allow/i.test(m[1]) ? 'allowed' : trace.verdict
    }
    if ((m = line.match(/^Drop-reason:\s*\(([^)]+)\)\s*(.*)$/))) {
      const code = ASA_DROP_CODES[m[1]] ?? 'asaOtherDrop'
      trace.findings.push({ code, severity: 'critical', params: { reason: m[1], description: m[2].trim() }, line: clipLine(line) })
      trace.verdict = 'dropped'
    }
  }
  flush()
  if (trace.verdict === 'unknown' && trace.steps.length > 0) {
    trace.verdict = trace.steps.some((s) => s.endsWith(':DROP')) ? 'dropped' : 'allowed'
  }
  return trace
}

export function parseAsaAspDrop(text: string): Finding[] {
  const findings: Finding[] = []
  let section = 'frame'
  for (const line of text.split(/\r?\n/)) {
    if (/^Frame drop:/i.test(line)) { section = 'frame'; continue }
    if (/^Flow drop:/i.test(line)) { section = 'flow'; continue }
    const m = line.match(/^\s+(.+?)\s+\(([a-z0-9-]+)\)\s+(\d+)\s*$/)
    if (!m || Number(m[3]) === 0) continue
    const code = ASA_DROP_CODES[m[2]] ?? 'asaOtherDrop'
    findings.push({
      code,
      severity: code === 'asaOtherDrop' ? 'warning' : 'critical',
      params: { reason: m[2], description: m[1].trim(), value: Number(m[3]), section },
      line: clipLine(line),
    })
  }
  return findings.sort((a, b) => Number(b.params.value) - Number(a.params.value))
}

/** Every finding code a parser can emit; the i18n test checks each has texts. */
export const FINDING_CODES = [
  'panSessionSummary', 'panSessionSummaryNat', 'panSessionNoReply', 'panSessionIncomplete', 'panSessionDeny', 'panSessionReset', 'panSessionThreat',
  'fgtImplicitDeny', 'fgtPolicyDeny', 'fgtRpf', 'fgtLocalIn', 'fgtIpsecSelector', 'fgtQuota', 'fgtEndpoint',
  'fgtNoSession', 'fgtAllowed', 'fgtPbr', 'fgtOtherDrop',
  'panPolicyDeny', 'panNoRoute', 'panNonSyn', 'panHostService', 'panDos', 'panMtu', 'panOtherDrop',
  'panRuleAllow', 'panRuleDeny', 'panDefaultDeny', 'panNoRuleMatch',
  'asaAclPhase', 'asaDropPhase', 'asaAclDrop', 'asaNoRoute', 'asaRpf', 'asaNonSyn', 'asaNoAdjacency',
  'asaNatFailed', 'asaOtherDrop',
] as const

// ---------------------------------------------------------------- How to collect it

export type FirewallVendor = 'fortigate' | 'paloalto' | 'asa'
export const FIREWALL_VENDORS: FirewallVendor[] = ['fortigate', 'paloalto', 'asa']

/** An IPv4/IPv6 address as typed, or null: only these reach the generated commands. */
export function cleanHost(value: string): string | null {
  const host = value.trim()
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) && host.split('.').every((part) => Number(part) <= 255)) return host
  if (/^[0-9a-f:]+$/i.test(host) && host.includes(':') && host.length <= 39) return host.toLowerCase()
  return null
}

export function cleanPort(value: string): string | null {
  const port = value.trim()
  return /^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535 ? String(Number(port)) : null
}

/**
 * CLI lines that produce the output this module reads, with the IP and port
 * filled in when they are valid. Lines starting with "#" are comments for the
 * technician (where to reproduce the problem); placeholders stay in <angle brackets>.
 */
export function collectCommands(vendor: FirewallVendor, hostInput: string, portInput: string): string[] {
  const host = cleanHost(hostInput)
  const port = cleanPort(portInput)
  const ip = host ?? '<ip>'
  const dport = port ?? '<port>'
  switch (vendor) {
    case 'fortigate':
      return [
        'diagnose debug reset',
        'diagnose debug flow filter clear',
        `diagnose debug flow filter addr ${ip}`,
        ...(port ? [`diagnose debug flow filter port ${port}`] : []),
        'diagnose debug flow show function-name enable',
        'diagnose debug console timestamp enable',
        'diagnose debug flow trace start 50',
        'diagnose debug enable',
        '# reproduce',
        'diagnose debug disable',
      ]
    case 'paloalto':
      return [
        'debug dataplane packet-diag clear all',
        `debug dataplane packet-diag set filter match destination ${ip}${port ? ` destination-port ${port}` : ''}`,
        `debug dataplane packet-diag set filter match source ${ip}`,
        'debug dataplane packet-diag set filter on',
        'show counter global filter delta yes packet-filter yes',
        '# reproduce',
        'show counter global filter delta yes packet-filter yes',
        'debug dataplane packet-diag set filter off',
        `test security-policy-match from <zone-from> to <zone-to> source <source-ip> destination ${ip} destination-port ${dport} protocol 6`,
      ]
    case 'asa':
      return [
        'clear asp drop',
        '# reproduce',
        'show asp drop',
        `packet-tracer input <in-interface> tcp <source-ip> 12345 ${ip} ${dport} detailed`,
      ]
  }
}
