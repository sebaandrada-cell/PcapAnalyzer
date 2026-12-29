// Types mirroring backend/app/models.py — the API contract.
import type { EvidenceCheck } from './evidence'
import { SseParser } from './sse'
import { supabaseClient } from './supabase'
import { getFormatLang } from './format'
import { translate } from './i18n'
import type { UpdateStatus } from './updateNotice'

export type Severity = 'critical' | 'warning' | 'info'

export interface FileInfo {
  name: string
  size_bytes: number
  /** Of the file as uploaded. Missing in the shared queue and in older results. */
  sha256?: string | null
}

export interface Summary {
  packets: number
  bytes: number
  duration_seconds: number
  conversations: number
  start_time_epoch: number | null
  end_time_epoch: number | null
  avg_packets_per_second: number
  avg_bytes_per_second: number
}

export interface ProtocolStat {
  protocol: string
  packets: number
  bytes: number
  packet_pct: number
  bytes_pct: number
}

export interface TimeSeriesPoint {
  t: number
  packets: number
  bytes: number
  retransmissions: number
  /** Frames of that second (missing in older results). */
  first_frame?: number
  last_frame?: number
}

export interface TrafficWindow {
  start: number
  end: number
  width: number
  buckets: {
    t: number
    packets: number
    bytes: number
    retransmissions: number
    first_frame: number
    last_frame: number
  }[]
  truncated: boolean
}

export interface TcpConversation {
  stream_id: number
  src: string
  src_port: number
  dst: string
  dst_port: number
  packets: number
  bytes: number
  bytes_src_to_dst: number
  bytes_dst_to_src: number
  start_time_epoch: number
  end_time_epoch: number
  duration_seconds: number
  retransmissions: number
  retransmission_pct: number
  zero_window_events: number
  mss_client: number | null
  mss_server: number | null
  handshake_rtt_ms: number | null
  // Wireshark TCP-analysis counters (absent in results from older backends)
  dup_acks?: number
  out_of_order?: number
  lost_segments?: number
  window_full?: number
  resets_midstream?: number
  rtt_avg_ms?: number | null
  rtt_max_ms?: number | null
}

export interface UdpConversation {
  stream_id: number
  src: string
  src_port: number
  dst: string
  dst_port: number
  packets: number
  bytes: number
  bytes_src_to_dst: number
  bytes_dst_to_src: number
  start_time_epoch: number
  end_time_epoch: number
  duration_seconds: number
}

export interface TopTalker {
  address: string
  packets: number
  bytes_sent: number
  bytes_received: number
  bytes_total: number
}

export interface Conversations {
  tcp: TcpConversation[]
  udp: UdpConversation[]
  top_talkers: TopTalker[]
}

export interface Tunnel {
  type: string
  peer_a: string
  peer_b: string
  packets: number
  packets_a_to_b: number
  packets_b_to_a: number
  bytes: number
  // Added in 1.5; optional so older analyses still render.
  bytes_a_to_b?: number
  bytes_b_to_a?: number
  duration_s?: number
  max_idle_s?: number
  handshakes?: number
}

export interface PacketRow {
  number: number
  time: number
  src: string
  dst: string
  protocol: string
  length: number
  info: string
  stream: number | null
  // Optional per-packet detail used by the display filter (absent in older results)
  sport?: number | null
  dport?: number | null
  ttl?: number | null
  tcp_flags?: string[]
  seq?: number | null
  ack?: number | null
  win?: number | null
  payload?: number | null
  rtt_ms?: number | null
  analysis?: string[]
  expert?: ExpertSeverity | null
  expert_message?: string | null
}

export type ExpertSeverity = 'error' | 'warning' | 'note' | 'chat'

export interface ExpertEntry {
  severity: ExpertSeverity
  group: string
  summary: string
  count: number
  first_packet: number
}

export interface ResolvedName {
  address: string
  name: string
}

export interface PacketListData {
  rows: PacketRow[]
  total: number
  truncated: boolean
}

export interface HttpRequestRow {
  time: number
  client: string
  server: string
  method: string
  host: string
  uri: string
  status: number | null
  /** Request to response time (http.time); absent in results from before 1.4.0. */
  response_ms?: number | null
}

export interface DnsQueryRow {
  name: string
  client: string
  server: string
  status: 'ok' | 'slow' | 'unanswered' | 'servfail' | 'nxdomain'
  latency_ms: number | null
}

export interface DhcpLeaseRow {
  client_mac: string
  hostname: string | null
  ip: string | null
  server: string | null
  status: 'bound' | 'nak' | 'no_offer' | 'offered' | 'declined' | 'released'
  latency_ms: number | null
}

export interface NetworkNeighbor {
  protocol: 'lldp' | 'cdp'
  name: string
  port: string
  port_description: string
  vlan: number | null
  mgmt_ip: string
  platform: string
  source_mac: string
  packets: number
  first_seen: number
}

export interface GatewayGuess {
  mac: string
  ip: string
  packets: number
  share_pct: number
  matches_dhcp: boolean
}

export interface NetworkLocation {
  neighbors: NetworkNeighbor[]
  gateway: GatewayGuess | null
  dhcp_routers: string[]
  dhcp_dns_servers: string[]
}

export interface ResponseSplit {
  server: string
  protocols: string[]
  network_ms: number | null
  network_samples: number
  server_ms: number
  server_p95_ms: number
  server_think_ms: number | null
  samples: number
  verdict: 'fast' | 'server' | 'network' | 'both' | 'unknown'
}

export interface ServiceTiming {
  server: string
  port: number
  name: string | null
  encrypted: boolean
  responses: number
  median_ms: number
  p95_ms: number
  max_ms: number
  network_ms: number | null
}

export interface ResponsePoint {
  service: number
  t: number
  wait_ms: number
  stream_id: number
  frame: number
}

export interface ResponseTimes {
  services: ServiceTiming[]
  points: ResponsePoint[]
  total_points: number
}

/** Milliseconds per phase; null = not seen or not measurable. */
export interface ConnectionTiming {
  stream_id: number
  client: string
  server: string
  port: number
  name: string | null
  start_s: number
  dns_ms: number | null
  connect_ms: number
  tls_ms: number | null
  wait_ms: number | null
  receive_ms: number | null
  total_ms: number
  answers: number
  slowest_frame: number | null
  outcome: 'ok' | 'refused' | 'no_answer' | 'tls_failed' | 'tls_no_answer' | 'unanswered'
}

export interface Waterfall {
  connections: ConnectionTiming[]
  total: number
}

export interface RuledOutCheck {
  code: 'loss' | 'blocked' | 'latency' | 'server' | 'receiver' | 'mtu' | 'dns' | 'tls' | 'dhcp' | 'addresses'
  status: 'ok' | 'one_way' | 'no_data'
  seen: number
  value: number | null
}

export interface ServiceResponseTime {
  protocol: string
  samples: number
  min_ms: number
  avg_ms: number
  max_ms: number
}

export interface TlsSession {
  stream_id: number
  client: string
  server: string
  version: string | null
  cipher: string | null
  sni: string | null
  alert: string | null
}

export interface Issue {
  id: string
  type: string
  severity: Severity
  title: string
  detail: string
  title_en?: string | null
  detail_en?: string | null
  conversation: string | null
  evidence: Record<string, unknown>
  proof?: IssueProof | null
}

/** Display filter that shows the issue in Wireshark, already counted by tshark. */
export interface IssueProof {
  filter: string
  frames: number
  first_frame: number
  last_frame: number
  /** The filter covers only the first cases of the issue. */
  partial: boolean
  /** tshark command that lists the same frames. */
  command: string
  /** Those frames in equal slices of `slot_s` seconds from the capture start. */
  slots?: number[]
  slot_s?: number | null
}

/** Handle of the investigation session the backend keeps for this analysis. */
export interface SessionInfo {
  id: string
  expires_at: number // epoch seconds
  ttl_minutes: number
  content_allowed: boolean
}

export interface SessionStatus extends SessionInfo {
  usage: Record<string, number>
  messages: number
}

export interface Meta {
  engine_version: string
  tshark_version: string
  analysis_duration_ms: number
  truncated_sections: string[]
}

export interface QualityNote {
  code: string
  severity: 'info' | 'warning'
  title: string
  detail: string
  title_en: string
  detail_en: string
}

/** Limits of the capture itself, assessed before the findings. */
export interface CaptureQuality {
  verdict: 'good' | 'fair' | 'poor'
  duplicate_frames: number
  duplicate_pct: number
  truncated_frames: number
  tcp_conversations_checked: number
  one_way_conversations: number
  midstream_conversations: number
  capture_drop_events?: number
  skipped_packets: number
  notes: QualityNote[]
}

export interface AnalysisResult {
  file: FileInfo
  summary: Summary
  protocols: ProtocolStat[]
  time_series: TimeSeriesPoint[]
  conversations: Conversations
  tunnels: Tunnel[]
  issues: Issue[]
  packet_list: PacketListData
  dns_queries: DnsQueryRow[]
  dhcp_leases: DhcpLeaseRow[]
  http_requests: HttpRequestRow[]
  service_response_times: ServiceResponseTime[]
  tls_sessions: TlsSession[]
  expert_info?: ExpertEntry[]
  resolved_names?: ResolvedName[]
  // Absent in results from older versions (e.g. an older demo.json).
  network_location?: NetworkLocation
  // Absent in results from older versions.
  response_split?: ResponseSplit[]
  response_times?: ResponseTimes
  waterfall?: Waterfall
  ruled_out?: RuledOutCheck[]
  decode_as?: string[]
  tls_decryption?: { keys: number; decrypted_streams: number } | null
  // Absent in results produced before 1.4.0 (e.g. an older demo.json).
  capture_quality?: CaptureQuality
  meta: Meta
  // null when sessions are disabled or the analysis ran in another process
  session?: SessionInfo | null
}

export const API_BASE: string = (import.meta.env.VITE_API_URL as string | undefined) ?? ''

function msg(key: string, params?: Record<string, string | number>): string {
  return translate(getFormatLang(), key, params)
}

// Every API call sends the UI language so server errors come back in it.
async function authHeaders(): Promise<Record<string, string>> {
  const lang = { 'Accept-Language': getFormatLang() }
  if (supabaseClient) {
    const { data, error } = await supabaseClient.auth.getSession()
    if (error) throw new Error(error.message)
    return data.session
      ? { ...lang, Authorization: `Bearer ${data.session.access_token}` }
      : lang
  }
  const token = sessionStorage.getItem('pcap.apiToken')
  return token ? { ...lang, Authorization: `Bearer ${token}` } : lang
}

async function parseOrThrow<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let detail = msg('api.httpError', { status: response.status })
    try {
      const body = (await response.json()) as { detail?: string }
      if (body.detail) detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    throw new Error(detail)
  }
  return (await response.json()) as T
}

function uploadForm(file: File, decodeAs: string[], tlsKeylog: File | null): FormData {
  const form = new FormData()
  form.append('file', file)
  for (const rule of decodeAs) form.append('decode_as', rule)
  if (tlsKeylog) form.append('tls_keylog', tlsKeylog)
  return form
}

export async function analyzePcap(
  file: File,
  decodeAs: string[] = [],
  tlsKeylog: File | null = null,
): Promise<AnalysisResult> {
  const form = uploadForm(file, decodeAs, tlsKeylog)
  const response = await fetch(`${API_BASE}/analyze`, {
    method: 'POST',
    headers: await authHeaders(),
    body: form,
  })
  return parseOrThrow<AnalysisResult>(response)
}

export interface TwoPointCapture {
  name: string
  packets: number
  start_epoch: number | null
  end_epoch: number | null
  unreadable_frames: number[]
}

export interface TwoPointDirection {
  sent: number
  received: number
  lost: number
  delay_ms: number | null
}

export type TwoPointChange = 'nat' | 'mss' | 'wscale_removed' | 'dscp' | 'seq_rewritten'

export interface TwoPointFlow {
  label: string
  a_to_b: TwoPointDirection | null
  b_to_a: TwoPointDirection | null
  lost: number
  hops: number | null
  changes: TwoPointChange[]
  translated: string | null
}

export interface TwoPointOnlyFlow {
  label: string
  packets: number
  syn_only: boolean
}

export interface TwoPointResult {
  point_a: TwoPointCapture
  point_b: TwoPointCapture
  matched_packets: number
  clock_offset_s: number | null
  offset_method: 'both_directions' | 'one_direction' | 'none'
  overlap_s: number
  delay_ms: number | null
  lost_a_to_b: number
  lost_b_to_a: number
  flows: TwoPointFlow[]
  only_a: TwoPointOnlyFlow[]
  only_b: TwoPointOnlyFlow[]
  truncated: boolean
}

/** Two captures of the same traffic at two points (A and B): where packets are lost. */
export async function comparePoints(pointA: File, pointB: File): Promise<TwoPointResult> {
  const form = new FormData()
  form.append('point_a', pointA)
  form.append('point_b', pointB)
  const response = await fetch(`${API_BASE}/compare-points`, {
    method: 'POST',
    headers: await authHeaders(),
    body: form,
  })
  return parseOrThrow<TwoPointResult>(response)
}

export interface AnonymizedCapture {
  blob: Blob
  packets: number
  /** Packets of a link type that is not supported: only their time and size are kept. */
  blanked: number
}

/** A copy of the capture without addresses, names or contents, to share it. */
export async function anonymizeCapture(file: File): Promise<AnonymizedCapture> {
  const form = new FormData()
  form.append('file', file)
  const response = await fetch(`${API_BASE}/anonymize`, {
    method: 'POST',
    headers: await authHeaders(),
    body: form,
  })
  if (!response.ok) await parseOrThrow<never>(response)
  return {
    blob: await response.blob(),
    packets: Number(response.headers.get('X-Capture-Packets') ?? 0),
    blanked: Number(response.headers.get('X-Capture-Blanked') ?? 0),
  }
}

interface JobStatus {
  job_id: string
  status: 'queued' | 'running' | 'done' | 'error'
  result?: AnalysisResult
  error?: string
}

/** Large captures: queue the analysis and poll until it finishes. */
export async function analyzePcapAsync(
  file: File,
  decodeAs: string[] = [],
  tlsKeylog: File | null = null,
): Promise<AnalysisResult> {
  const form = uploadForm(file, decodeAs, tlsKeylog)
  const submitted = await fetch(`${API_BASE}/analyze/async`, {
    method: 'POST',
    headers: await authHeaders(),
    body: form,
  })
  const { job_id } = await parseOrThrow<{ job_id: string }>(submitted)

  const deadline = Date.now() + 30 * 60 * 1000
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1500))
    const response = await fetch(`${API_BASE}/jobs/${job_id}`, { headers: await authHeaders() })
    const job = await parseOrThrow<JobStatus>(response)
    if (job.status === 'done' && job.result) return job.result
    if (job.status === 'error') throw new Error(job.error ?? msg('api.analysisFailed'))
  }
  throw new Error(msg('api.analysisTimeout'))
}

/** Threshold above which the async queue is used instead of /analyze. */
export const ASYNC_THRESHOLD_BYTES = 20 * 1024 * 1024

export async function exportReport(
  analysis: AnalysisResult,
  diagnosis: string | null,
): Promise<void> {
  const response = await fetch(`${API_BASE}/report`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...await authHeaders() },
    body: JSON.stringify({ analysis, diagnosis }),
  })
  if (!response.ok) {
    throw new Error(msg('api.reportFailed', { status: response.status }))
  }
  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${getFormatLang() === 'en' ? 'report' : 'informe'}-${analysis.file.name.replace(/[^A-Za-z0-9._-]/g, '_')}.pdf`
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}



// ---- investigation sessions -------------------------------------------------
export const INVESTIGATE_SENTINEL = '__investigate__'

export async function getSession(id: string): Promise<SessionStatus> {
  const response = await fetch(`${API_BASE}/sessions/${encodeURIComponent(id)}`, {
    headers: await authHeaders(),
  })
  return parseOrThrow<SessionStatus>(response)
}

export async function patchSession(id: string, contentAllowed: boolean): Promise<SessionStatus> {
  const response = await fetch(`${API_BASE}/sessions/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', ...await authHeaders() },
    body: JSON.stringify({ content_allowed: contentAllowed }),
  })
  return parseOrThrow<SessionStatus>(response)
}

export interface PacketQueryResult {
  filter: string
  rows: PacketRow[]
  offset: number
  has_more: boolean
  /** Total matches when everything fitted in the page, else null. */
  matched: number | null
}

export class PacketQueryError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/** Apply a real Wireshark display filter to the whole capture kept for the session. */
export async function queryPackets(
  sessionId: string,
  filter: string,
  signal?: AbortSignal,
  limit = 1000,
): Promise<PacketQueryResult> {
  const response = await fetch(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/packets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...await authHeaders() },
    body: JSON.stringify({ filter, limit }),
    signal,
  })
  if (!response.ok) {
    let detail = ''
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string') detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    throw new PacketQueryError(response.status, detail)
  }
  return (await response.json()) as PacketQueryResult
}

export async function deleteSession(id: string): Promise<void> {
  const response = await fetch(`${API_BASE}/sessions/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: await authHeaders(),
  })
  if (!response.ok && response.status !== 404) {
    throw new Error(msg('api.sessionDeleteFailed', { status: response.status }))
  }
}

export interface ChatHandlers {
  onToolStart(d: { name: string; label: string }): void
  onToolEnd(d: { name: string; ms: number; is_error: boolean; truncated: boolean }): void
  onText(delta: string): void
  onUsage(d: Record<string, number>): void
  onChecking(): void
  onChecked(d: EvidenceCheck): void
  onDone(d: { stop_reason: string; limited: boolean; demo?: boolean }): void
  onError(d: { code: string; message: string }): void
}

/** A non-2xx answer before the stream started (404 session, 409 busy, 429 quota, 503 no AI). */
export class ChatHttpError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/**
 * Ask the investigation agent and stream its events. Resolves when the stream
 * ends; rejects with ChatHttpError before the stream, or with the fetch error
 * (AbortError included) when the connection drops.
 */
export async function chatStream(
  sessionId: string,
  message: string,
  lang: 'es' | 'en',
  handlers: ChatHandlers,
  signal?: AbortSignal,
): Promise<void> {
  const response = await fetch(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream', ...await authHeaders() },
    body: JSON.stringify({ message, lang }),
    signal,
  })
  if (!response.ok) {
    let detail = msg('api.httpError', { status: response.status })
    try {
      const body = (await response.json()) as { detail?: string }
      if (body.detail) detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    throw new ChatHttpError(response.status, detail)
  }
  if (!response.body) throw new ChatHttpError(response.status, msg('api.emptyResponse'))
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const parser = new SseParser()
  const dispatch = (event: string, data: unknown) => {
    const d = data as Record<string, unknown>
    switch (event) {
      case 'tool_start':
        handlers.onToolStart(d as { name: string; label: string })
        break
      case 'tool_end':
        handlers.onToolEnd(d as { name: string; ms: number; is_error: boolean; truncated: boolean })
        break
      case 'text':
        handlers.onText(String(d.delta ?? ''))
        break
      case 'usage':
        handlers.onUsage(d as Record<string, number>)
        break
      case 'checking':
        handlers.onChecking()
        break
      case 'checked':
        handlers.onChecked(data as EvidenceCheck)
        break
      case 'done':
        handlers.onDone(d as { stop_reason: string; limited: boolean; demo?: boolean })
        break
      case 'error':
        handlers.onError(d as { code: string; message: string })
        break
      default:
        break
    }
  }
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    for (const ev of parser.push(decoder.decode(value, { stream: true }))) dispatch(ev.event, ev.data)
  }
  for (const ev of parser.push(decoder.decode())) dispatch(ev.event, ev.data)
  for (const ev of parser.flush()) dispatch(ev.event, ev.data)
}

export interface StreamGraphPoint {
  t: number
  ab_bps: number
  ba_bps: number
  ab_in_flight: number | null
  ba_in_flight: number | null
  ab_window: number | null
  ba_window: number | null
  ab_retrans: number
  ba_retrans: number
}

export type StreamGraphVerdict = 'few_data' | 'loss' | 'receiver_window' | 'sender'

export interface StreamGraphDirection {
  bytes: number
  data_packets: number
  avg_bps: number
  max_in_flight: number
  retransmissions: number
  loss_pct: number
  window_full_pct: number
  zero_window: number
  verdict: StreamGraphVerdict
}

export interface StreamGraph {
  stream: number
  a: string
  b: string
  start: number
  duration: number
  bucket_s: number
  a_to_b: StreamGraphDirection
  b_to_a: StreamGraphDirection
  points: StreamGraphPoint[]
  window_scaling_unknown: boolean
  truncated: boolean
}

/** Throughput, bytes in flight and window of one TCP conversation (whole capture). */
export async function fetchStreamGraph(sessionId: string, stream: number, signal?: AbortSignal): Promise<StreamGraph> {
  const response = await fetch(
    `${API_BASE}/sessions/${encodeURIComponent(sessionId)}/streams/${Math.trunc(stream)}/graph`,
    { headers: await authHeaders(), signal },
  )
  return parseOrThrow<StreamGraph>(response)
}

/** The traffic between two moments (seconds from the start), in finer intervals. */
export async function fetchTraffic(sessionId: string, start: number, end: number, signal?: AbortSignal): Promise<TrafficWindow> {
  const query = new URLSearchParams({ start: String(start), end: String(end) })
  const response = await fetch(
    `${API_BASE}/sessions/${encodeURIComponent(sessionId)}/traffic?${query}`,
    { headers: await authHeaders(), signal },
  )
  return parseOrThrow<TrafficWindow>(response)
}

export interface AiVisibility {
  header_prefixes: string[]
  filter_prefixes: string[]
  content_fields: string[]
  // Protocols whose fields are allowlisted one by one (newer backends): any
  // other field of theirs counts as content.
  field_by_field_protocols?: string[]
  query_hidden_fields: string[]
  hidden_info_protocols: string[]
  // Allowlist: the Info column is shown only for these protocols (newer backends).
  info_protocols?: string[]
  /** Info values hidden whatever the protocol (Wi-Fi names: SSID, MESHID). */
  hidden_info_values?: string[]
  masked_headers: string[]
  masked_parameters: string[]
  masked_schemes: string[]
}

/** The exact field lists the backend enforces for the AI (public, static). */
export async function fetchAiVisibility(signal?: AbortSignal): Promise<AiVisibility> {
  const response = await fetch(`${API_BASE}/ai/visibility`, { signal })
  return parseOrThrow<AiVisibility>(response)
}

/** Whether a newer release exists; the backend asks GitHub at most once a day. */
export async function fetchUpdateStatus(signal?: AbortSignal): Promise<UpdateStatus> {
  const response = await fetch(`${API_BASE}/health/update`, { signal })
  return parseOrThrow<UpdateStatus>(response)
}

export interface ConfigIntentAnswer {
  template: string | null
  values: Record<string, string>
  model: string
}

/** Free text to the config generator's form (AI). Throws when the AI is not available. */
export async function fetchConfigIntent(
  text: string,
  vendor: 'fortios' | 'panos',
  names: { interfaces: string[]; zones: string[]; addresses: string[] },
  signal?: AbortSignal,
): Promise<ConfigIntentAnswer> {
  const response = await fetch(`${API_BASE}/ai/config-intent`, {
    method: 'POST',
    headers: { ...(await authHeaders()), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text: text.slice(0, 1000),
      vendor,
      names: {
        interfaces: names.interfaces.slice(0, 300),
        zones: names.zones.slice(0, 300),
        addresses: names.addresses.slice(0, 300),
      },
    }),
    signal,
  })
  return parseOrThrow<ConfigIntentAnswer>(response)
}
