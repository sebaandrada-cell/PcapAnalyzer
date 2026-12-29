// Text for the ticket: a short summary of the analysis ready to paste into
// ServiceNow, Jira, Autotask or ConnectWise (symptom, probable cause, evidence,
// next step), and a variant for the provider (ISP, vendor TAC) with the data
// they usually ask for. Everything is built from the analysis result in the
// browser; nothing is sent anywhere.
//
// Strings that come from the capture (host names, SNI, DNS names) are not
// trusted: control characters are removed, and in Markdown the characters that
// would turn into links, HTML or table cells are escaped.
// Pure module: `node --test src/ticketText.test.ts`.
import type { AnalysisResult, Issue, IssueProof, Severity, TcpConversation } from './api.ts'
import { formatPlain } from './format.ts'
import { isPrivateIp } from './hostOutput.ts'
import { GUIDE_STEPS, evidenceRows, issueGuide, type Guide } from './issueGuide.ts'
import { parseTime, type CaptureContext } from './captureContext.ts'
import { sortForSymptom, symptomRelevance, type Symptom } from './symptoms.ts'

export type TicketAudience = 'ticket' | 'vendor'
export type TicketFormat = 'markdown' | 'text'

type Translate = (key: string, params?: Record<string, string | number>) => string

export interface TicketOptions {
  audience: TicketAudience
  format: TicketFormat
  lang: 'es' | 'en'
  symptom: Symptom | null
  context?: CaptureContext
  /** Replace private IPv4 addresses with interno-1, interno-2... */
  maskInternal: boolean
}

export const TICKET_MAX_EVIDENCE = 5
const EVIDENCE_KEYS = 3
const SKIP_EVIDENCE = new Set(['stream_id', 'tcp_stream'])
const MAX_FIELD = 300
// Synthetic captures start at epoch 0: a date before 2000 is not a real one.
const MIN_REAL_EPOCH = 946684800

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 }

/** Untrusted text on one line, without control characters, clipped. */
export function oneLine(value: string): string {
  // eslint-disable-next-line no-control-regex
  const flat = value.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length > MAX_FIELD ? `${flat.slice(0, MAX_FIELD - 1)}…` : flat
}

/**
 * Escapes what Markdown would read as markup: links, emphasis, HTML, code, table
 * cells. Underscores stay: evidence keys are full of them and GitHub-style
 * Markdown does not read an underscore inside a word as emphasis.
 */
export function mdEscape(value: string): string {
  return value.replace(/([\\`*[\]<>|#!~])/g, '\\$1')
}

export function utcStamp(epoch: number | null | undefined): string | null {
  if (epoch === null || epoch === undefined || !Number.isFinite(epoch) || epoch < MIN_REAL_EPOCH) return null
  return `${new Date(epoch * 1000).toISOString().slice(0, 19).replace('T', ' ')} UTC`
}

function duration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '?'
  if (seconds < 60) return `${formatPlain(Math.round(seconds * 10) / 10)} s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} min ${Math.round(seconds % 60)} s`
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g

/** Same private address, same label, across the whole text. */
export function maskPrivateIps(text: string, labels: Map<string, string>): string {
  return text.replace(IPV4, (ip) => {
    if (!isPrivateIp(ip)) return ip
    let label = labels.get(ip)
    if (!label) {
      label = `interno-${labels.size + 1}`
      labels.set(ip, label)
    }
    return label
  })
}

/** Most useful issue first: the symptom's direct matches, then by severity. */
export function rankIssues(issues: readonly Issue[], symptom: Symptom | null): Issue[] {
  if (symptom) return sortForSymptom(issues, symptom)
  return issues
    .map((issue, index) => ({ issue, index }))
    .sort((a, b) => SEVERITY_RANK[a.issue.severity] - SEVERITY_RANK[b.issue.severity] || a.index - b.index)
    .map(({ issue }) => issue)
}

class Writer {
  lines: string[] = []
  private format: TicketFormat
  constructor(format: TicketFormat) {
    this.format = format
  }
  /** Text from the capture or the result: cleaned, escaped in Markdown. */
  v(value: string): string {
    const flat = oneLine(value)
    return this.format === 'markdown' ? mdEscape(flat) : flat
  }
  heading(text: string, level = 2): void {
    if (this.lines.length) this.lines.push('')
    this.lines.push(this.format === 'markdown' ? `${'#'.repeat(level)} ${text}` : text.toUpperCase())
  }
  field(label: string, value: string): void {
    this.lines.push(this.format === 'markdown' ? `**${label}:** ${value}` : `${label}: ${value}`)
  }
  para(text: string): void {
    this.lines.push(text)
  }
  item(text: string): void {
    this.lines.push(`- ${text}`)
  }
  numbered(index: number, text: string): void {
    this.lines.push(`${index}. ${text}`)
  }
  code(text: string): string {
    return this.format === 'markdown' ? `\`${text.replace(/`/g, "'")}\`` : text
  }
  note(text: string): void {
    this.lines.push('')
    this.lines.push(this.format === 'markdown' ? `_${text}_` : text)
  }
}

const issueTitle = (issue: Issue, lang: 'es' | 'en') => (lang === 'en' && issue.title_en) || issue.title
const issueDetail = (issue: Issue, lang: 'es' | 'en') => (lang === 'en' && issue.detail_en) || issue.detail

function evidenceSummary(issue: Issue): string {
  return evidenceRows(issue.evidence)
    .filter((row) => !SKIP_EVIDENCE.has(row.key))
    .slice(0, EVIDENCE_KEYS)
    .map((row) => `${row.key}=${row.value}`)
    .join(', ')
}

function streamOf(issue: Issue): number | null {
  const value = issue.evidence['stream_id'] ?? issue.evidence['tcp_stream']
  return typeof value === 'number' ? value : null
}

function conversationMetrics(conv: TcpConversation, t: Translate): string {
  const parts = [t('ticket.metricRetrans', { pct: formatPlain(Math.round(conv.retransmission_pct * 10) / 10) })]
  if (conv.handshake_rtt_ms !== null) parts.push(t('ticket.metricRtt', { ms: Math.round(conv.handshake_rtt_ms) }))
  const mss = [conv.mss_client, conv.mss_server].filter((value): value is number => value !== null)
  if (mss.length) parts.push(t('ticket.metricMss', { mss: mss.join('/') }))
  if (conv.zero_window_events > 0) parts.push(t('ticket.metricZeroWindow', { count: conv.zero_window_events }))
  return parts.join(', ')
}

/** "42 tramas, de la 10 a la 93", also used by the issue list. */
export function framesText(proof: IssueProof, t: Translate): string {
  const text = proof.frames === 1
    ? t('issues.proofFrame', { first: proof.first_frame })
    : t('issues.proofFrames', { count: proof.frames, first: proof.first_frame, last: proof.last_frame })
  return proof.partial ? `${text}; ${t('issues.proofPartial')}` : text
}

/**
 * Filter and frames of an issue. A filter that would not work once pasted is
 * left out (cut by length, or with its private addresses replaced by labels):
 * the frame numbers are still enough to find the packets.
 */
function proofText(issue: Issue, opts: TicketOptions, t: Translate, w: Writer): string | null {
  if (!issue.proof) return null
  const { filter } = issue.proof
  const masked = opts.maskInternal && maskPrivateIps(filter, new Map()) !== filter
  const frames = framesText(issue.proof, t)
  if (masked || oneLine(filter) !== filter) return frames
  return `${t('ticket.filter')} ${w.code(filter)} (${frames})`
}

function captureLine(result: AnalysisResult, w: Writer, t: Translate): string {
  const parts = [w.v(result.file.name)]
  const start = utcStamp(result.summary.start_time_epoch)
  if (start) parts.push(start)
  parts.push(duration(result.summary.duration_seconds))
  parts.push(t('ticket.packets', { count: result.summary.packets }))
  if (result.capture_quality) parts.push(t(`ticket.quality.${result.capture_quality.verdict}`))
  return parts.join(' · ')
}

/** The answers to who, when and where, as far as they were given. */
function contextFields(context: CaptureContext | undefined, t: Translate, w: Writer): void {
  if (!context) return
  if (context.who) w.field(t('context.ticketWho'), t(`context.who.${context.who}`))
  if (context.when === 'time' ? parseTime(context.time) : context.when) {
    w.field(t('context.ticketWhen'), context.when === 'time' ? t('context.localTime', { time: context.time }) : t(`context.when.${context.when}`))
  }
  if (context.where) w.field(t('context.ticketWhere'), t(`context.where.${context.where}`))
}

function ticketBody(result: AnalysisResult, ranked: Issue[], opts: TicketOptions, t: Translate, w: Writer): void {
  const { lang, symptom } = opts
  w.heading(t('ticket.titleTicket'))
  if (symptom) w.field(t('ticket.symptom'), t(`symptoms.${symptom}.label`))
  contextFields(opts.context, t, w)
  w.field(t('ticket.capture'), captureLine(result, w, t))
  if (result.file.sha256) w.field('SHA-256', w.v(result.file.sha256))

  const top = ranked[0]
  w.heading(t('ticket.cause'), 3)
  if (!top) {
    w.para(t('ticket.noIssues'))
  } else {
    const weak = symptom !== null && symptomRelevance(symptom, top.type) === 0
    w.para(`${w.v(issueTitle(top, lang))} (${t(`issues.${top.severity}`)})`)
    w.para(w.v(issueDetail(top, lang)))
    if (weak) w.para(t('ticket.weakMatch'))
  }

  if (ranked.length) {
    w.heading(t('ticket.evidence'), 3)
    for (const issue of ranked.slice(0, TICKET_MAX_EVIDENCE)) {
      const parts = [`[${t(`issues.${issue.severity}`)}] ${w.v(issueTitle(issue, lang))}`]
      if (issue.conversation) parts.push(w.code(oneLine(issue.conversation)))
      const evidence = evidenceSummary(issue)
      if (evidence) parts.push(w.v(evidence))
      const proof = proofText(issue, opts, t, w)
      if (proof) parts.push(proof)
      w.item(parts.join(' — '))
    }
    if (ranked.length > TICKET_MAX_EVIDENCE) w.para(t('ticket.more', { count: ranked.length - TICKET_MAX_EVIDENCE }))
  }

  w.heading(t('ticket.next'), 3)
  if (top) {
    const guide = issueGuide(top.type)
    // The one test to do first, and how to read its result.
    for (const key of ['test', 'confirm', 'discard'] as const) {
      w.field(t(`issues.next.${key}`), t(`nextStep.${guide}.${key}`))
    }
    w.para('')
    for (let step = 1; step <= GUIDE_STEPS; step += 1) w.numbered(step, t(`issueGuide.${guide}.steps.${step}`))
    w.field(t('issues.ownerTitle'), t(`issueGuide.${guide}.owner`))
  } else {
    w.para(t('ticket.nextNoIssues'))
  }
}

function vendorBody(result: AnalysisResult, ranked: Issue[], opts: TicketOptions, t: Translate, w: Writer): void {
  const { lang, symptom } = opts
  w.heading(t('ticket.titleVendor'))
  if (symptom) w.field(t('ticket.symptom'), t(`symptoms.${symptom}.label`))
  contextFields(opts.context, t, w)
  const start = utcStamp(result.summary.start_time_epoch)
  const end = utcStamp(result.summary.end_time_epoch)
  w.field(t('ticket.window'), start && end
    ? `${start} → ${end} (${duration(result.summary.duration_seconds)})`
    : duration(result.summary.duration_seconds))
  w.field(t('ticket.capture'), captureLine(result, w, t))
  if (result.file.sha256) w.field('SHA-256', w.v(result.file.sha256))

  const location = result.network_location
  const point: string[] = []
  if (location?.gateway) point.push(t('ticket.gateway', { ip: w.v(location.gateway.ip), mac: w.v(location.gateway.mac) }))
  for (const neighbor of location?.neighbors.slice(0, 2) ?? []) {
    point.push(t('ticket.switchPort', {
      name: w.v(neighbor.name || '?'),
      port: w.v(neighbor.port || '?'),
      vlan: neighbor.vlan ?? '-',
    }))
  }
  if (point.length) w.field(t('ticket.point'), point.join('; '))

  w.heading(t('ticket.flows'), 3)
  const affected = ranked.filter((issue) => issue.severity !== 'info').slice(0, TICKET_MAX_EVIDENCE)
  if (!affected.length) w.para(t('ticket.noIssues'))
  const byStream = new Map(result.conversations.tcp.map((conv) => [conv.stream_id, conv]))
  for (const issue of affected) {
    const parts = [`[${t(`issues.${issue.severity}`)}] ${w.v(issueTitle(issue, lang))}`]
    if (issue.conversation) parts.push(w.code(oneLine(issue.conversation)))
    const stream = streamOf(issue)
    const conv = stream === null ? undefined : byStream.get(stream)
    const window = conv ? utcStamp(conv.start_time_epoch) : null
    if (window) parts.push(window)
    if (conv) parts.push(conversationMetrics(conv, t))
    else {
      const evidence = evidenceSummary(issue)
      if (evidence) parts.push(w.v(evidence))
    }
    const proof = proofText(issue, opts, t, w)
    if (proof) parts.push(proof)
    w.item(parts.join(' — '))
  }

  w.heading(t('ticket.ask'), 3)
  const top = ranked.find((issue) => issue.severity !== 'info')
  w.para(top ? t(`ticket.askKind.${askKind(top.type)}`) : t('ticket.askNone'))
  w.para(t('ticket.captureAvailable'))
}

export const ASK_KINDS = ['loss', 'latency', 'blocked', 'mtu', 'vpn', 'dns', 'server', 'other'] as const
export type AskKind = (typeof ASK_KINDS)[number]

const ASK_BY_GUIDE: Partial<Record<Guide, AskKind>> = {
  tcpLoss: 'loss', voip: 'loss', wifi: 'loss', tcpLatency: 'latency', tcpBlocked: 'blocked', tcpIdle: 'blocked', outage: 'loss', icmp: 'blocked',
  mtu: 'mtu', vpn: 'vpn', dns: 'dns', tcpReceiver: 'server', tcpTuning: 'server', slowServer: 'server',
  reach: 'loss', bgp: 'loss', storm: 'loss', burst: 'loss', snmp: 'blocked', mail: 'server', database: 'server', http: 'server', tlsHandshake: 'server',
}

/** What to ask the provider for, by the kind of the main finding. */
export function askKind(type: string): AskKind {
  return ASK_BY_GUIDE[issueGuide(type)] ?? 'other'
}

/**
 * The ticket or provider text for an analysis. `t` translates UI keys in the
 * chosen language; the result is plain text (Markdown or not) to copy.
 */
export function buildTicketText(result: AnalysisResult, opts: TicketOptions, t: Translate): string {
  const w = new Writer(opts.format)
  const ranked = rankIssues(result.issues, opts.symptom)
  if (opts.audience === 'vendor') vendorBody(result, ranked, opts, t, w)
  else ticketBody(result, ranked, opts, t, w)
  const tshark = /\d+\.\d+(?:\.\d+)?/.exec(result.meta.tshark_version ?? '')?.[0] ?? oneLine(result.meta.tshark_version ?? '?')
  w.note(t('ticket.footer', { version: result.meta.engine_version, tshark }))
  let text = w.lines.join('\n') + '\n'
  if (opts.maskInternal) text = maskPrivateIps(text, new Map())
  return text
}
