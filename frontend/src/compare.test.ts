import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AnalysisResult, Issue, Severity, TcpConversation } from './api.ts'
import {
  compareAnalyses,
  compareIssues,
  compareMetrics,
  compareNotes,
  compareProtocols,
  metricTrend,
} from './compare.ts'

function issue(type: string, severity: Severity = 'warning', id = `${type}-${severity}`): Issue {
  return { id, type, severity, title: type, detail: '', conversation: null, evidence: {} }
}

function many(type: string, count: number, severity: Severity = 'warning'): Issue[] {
  return Array.from({ length: count }, (_, i) => issue(type, severity, `${type}-${i}`))
}

function tcp(overrides: Partial<TcpConversation> = {}): TcpConversation {
  return {
    stream_id: 0, src: '10.0.0.1', src_port: 50000, dst: '10.0.0.2', dst_port: 443,
    packets: 100, bytes: 10000, bytes_src_to_dst: 5000, bytes_dst_to_src: 5000,
    start_time_epoch: 0, end_time_epoch: 1, duration_seconds: 1,
    retransmissions: 0, retransmission_pct: 0, zero_window_events: 0,
    mss_client: 1460, mss_server: 1460, handshake_rtt_ms: 10,
    ...overrides,
  }
}

function analysis(overrides: Partial<AnalysisResult> = {}): AnalysisResult {
  return {
    file: { name: 'a.pcap', size_bytes: 1000 },
    summary: {
      packets: 1000, bytes: 100000, duration_seconds: 60, conversations: 10,
      start_time_epoch: 0, end_time_epoch: 60, avg_packets_per_second: 16, avg_bytes_per_second: 1600,
    },
    protocols: [],
    time_series: [],
    conversations: { tcp: [], udp: [], top_talkers: [] },
    tunnels: [],
    issues: [],
    packet_list: { rows: [], total: 0, truncated: false },
    dns_queries: [],
    dhcp_leases: [],
    http_requests: [],
    service_response_times: [],
    tls_sessions: [],
    meta: { engine_version: '1.5.8', tshark_version: '4.2.2', analysis_duration_ms: 1, truncated_sections: [] },
    ...overrides,
  }
}

test('issue types only in one capture are new or resolved', () => {
  const deltas = compareIssues([issue('dns_slow')], [issue('tcp_syn_rst', 'critical')])
  assert.deepEqual(
    deltas.map((d) => [d.type, d.trend, d.refCount, d.curCount]),
    [
      ['tcp_syn_rst', 'new', 0, 1],
      ['dns_slow', 'resolved', 1, 0],
    ],
  )
})

test('a type matches across captures whatever addresses its instances carry', () => {
  const ref = { ...issue('tcp_retransmissions'), conversation: '10.1.0.5:1 → 10.1.0.9:443' }
  const cur = { ...issue('tcp_retransmissions'), conversation: '192.168.7.5:1 → 192.168.7.9:443' }
  const [delta] = compareIssues([ref], [cur])
  assert.equal(delta.trend, 'same')
  assert.equal(delta.sample, cur)
})

test('severity decides before the number of instances', () => {
  const worse = compareIssues(many('tcp_retransmissions', 5), [issue('tcp_retransmissions', 'critical')])
  assert.equal(worse[0].trend, 'worse')
  const better = compareIssues([issue('tcp_retransmissions', 'critical')], many('tcp_retransmissions', 5))
  assert.equal(better[0].trend, 'better')
})

test('instance counts need both the factor and a minimum difference', () => {
  assert.equal(compareIssues(many('dns_slow', 1), many('dns_slow', 2))[0].trend, 'same')
  assert.equal(compareIssues(many('dns_slow', 2), many('dns_slow', 4))[0].trend, 'worse')
  assert.equal(compareIssues(many('dns_slow', 10), many('dns_slow', 12))[0].trend, 'same')
  assert.equal(compareIssues(many('dns_slow', 6), many('dns_slow', 2))[0].trend, 'better')
})

test('issues are ordered new, worse, same, better, resolved and by severity inside', () => {
  const ref = [...many('a_same', 1), ...many('b_resolved', 1), ...many('c_better', 6)]
  const cur = [...many('a_same', 1), ...many('c_better', 2), issue('d_new', 'info'), issue('e_new', 'critical')]
  assert.deepEqual(
    compareIssues(ref, cur).map((d) => d.type),
    ['e_new', 'd_new', 'a_same', 'c_better', 'b_resolved'],
  )
})

test('metric trend ignores small, relative or under-sampled changes', () => {
  const m = (value: number | null, samples = 100) => ({ value, samples })
  assert.equal(metricTrend(m(1), m(5), 'pct'), 'worse')
  assert.equal(metricTrend(m(5), m(1), 'pct'), 'better')
  assert.equal(metricTrend(m(1), m(1.5), 'pct'), 'same') // under 1 point
  assert.equal(metricTrend(m(40), m(45), 'pct'), 'same') // under 25 %
  assert.equal(metricTrend(m(10), m(25), 'ms'), 'same') // under 20 ms
  assert.equal(metricTrend(m(10), m(80), 'ms'), 'worse')
  assert.equal(metricTrend(m(1, 3), m(50), 'pct'), 'na')
  assert.equal(metricTrend(m(null, 0), m(50), 'pct'), 'na')
})

test('TCP metrics aggregate every conversation', () => {
  const reference = analysis({
    conversations: {
      tcp: Array.from({ length: 10 }, (_, i) => tcp({ stream_id: i, retransmissions: 0, handshake_rtt_ms: 10 })),
      udp: [],
      top_talkers: [],
    },
  })
  const current = analysis({
    conversations: {
      tcp: Array.from({ length: 10 }, (_, i) =>
        tcp({ stream_id: i, retransmissions: 6, handshake_rtt_ms: 120, zero_window_events: i < 5 ? 1 : 0 }),
      ),
      udp: [],
      top_talkers: [],
    },
  })
  const byKey = new Map(compareMetrics(reference, current).map((m) => [m.key, m]))
  assert.equal(byKey.get('tcpRetransmissions')?.ref, 0)
  assert.equal(byKey.get('tcpRetransmissions')?.cur, 6)
  assert.equal(byKey.get('tcpRetransmissions')?.trend, 'worse')
  assert.equal(byKey.get('tcpHandshakeRtt')?.cur, 120)
  assert.equal(byKey.get('tcpHandshakeRtt')?.trend, 'worse')
  assert.equal(byKey.get('tcpZeroWindow')?.cur, 50)
  // No DNS, HTTP, TLS or DHCP in either capture: those rows are left out.
  assert.equal(byKey.has('dnsFailed'), false)
  assert.equal(byKey.has('httpErrors'), false)
})

test('DNS, HTTP and service response times are compared', () => {
  const dns = (status: 'ok' | 'slow' | 'unanswered', latency: number | null) =>
    ({ name: 'x.example', client: '10.0.0.1', server: '10.0.0.53', status, latency_ms: latency })
  const reference = analysis({
    dns_queries: Array.from({ length: 10 }, () => dns('ok', 20)),
    http_requests: Array.from({ length: 10 }, () => (
      { time: 0, client: 'c', server: 's', method: 'GET', host: 'h', uri: '/', status: 200, response_ms: 50 }
    )),
    service_response_times: [
      { protocol: 'SMB2', samples: 50, min_ms: 1, avg_ms: 5, max_ms: 9 },
      { protocol: 'LDAP', samples: 50, min_ms: 1, avg_ms: 5, max_ms: 9 },
    ],
  })
  const current = analysis({
    dns_queries: [...Array.from({ length: 8 }, () => dns('ok', 30)), dns('unanswered', null), dns('unanswered', null)],
    http_requests: Array.from({ length: 10 }, (_, i) => (
      { time: 0, client: 'c', server: 's', method: 'GET', host: 'h', uri: '/', status: i < 3 ? 503 : 200, response_ms: 50 }
    )),
    service_response_times: [{ protocol: 'SMB2', samples: 50, min_ms: 1, avg_ms: 90, max_ms: 400 }],
  })
  const byKey = new Map(compareMetrics(reference, current).map((m) => [m.protocol ?? m.key, m]))
  assert.equal(byKey.get('dnsFailed')?.cur, 20)
  assert.equal(byKey.get('dnsFailed')?.trend, 'worse')
  assert.equal(byKey.get('dnsLatency')?.trend, 'same') // 20 -> 30 ms
  assert.equal(byKey.get('httpErrors')?.cur, 30)
  assert.equal(byKey.get('httpLatency')?.trend, 'same')
  assert.equal(byKey.get('SMB2')?.key, 'srt')
  assert.equal(byKey.get('SMB2')?.trend, 'worse')
  assert.equal(byKey.has('LDAP'), false) // only in the reference
})

test('protocols that appear, disappear or change share are listed', () => {
  const p = (protocol: string, pct: number) => ({ protocol, packets: 1, bytes: 1, packet_pct: pct, bytes_pct: pct })
  const deltas = compareProtocols(
    analysis({ protocols: [p('TCP', 80), p('DNS', 10), p('NTP', 10)] }),
    analysis({ protocols: [p('TCP', 60), p('DNS', 12), p('ICMP', 28)] }),
  )
  assert.deepEqual(
    deltas.map((d) => [d.protocol, d.change]),
    [
      ['ICMP', 'appeared'],
      ['NTP', 'gone'],
      ['TCP', 'changed'],
    ],
  )
})

test('notes warn about captures that are hard to compare', () => {
  const poor = {
    verdict: 'poor' as const, duplicate_frames: 0, duplicate_pct: 0, truncated_frames: 0,
    tcp_conversations_checked: 0, one_way_conversations: 0, midstream_conversations: 0, skipped_packets: 0, notes: [],
  }
  const reference = analysis({ capture_quality: poor })
  const current = analysis({
    file: { name: 'b.pcap', size_bytes: 1 },
    summary: { ...analysis().summary, duration_seconds: 600 },
    meta: { ...analysis().meta, engine_version: '1.5.7' },
  })
  assert.deepEqual(compareNotes(reference, current), ['refQualityPoor', 'durationMismatch', 'engineMismatch'])
  assert.deepEqual(compareNotes(analysis(), analysis()), ['sameCapture'])
})

test('older results without the optional sections still compare', () => {
  const old = analysis()
  delete (old as Partial<AnalysisResult>).capture_quality
  delete (old as { dhcp_leases?: unknown }).dhcp_leases
  const result = compareAnalyses(old, analysis({ issues: [issue('dns_slow')] }))
  assert.equal(result.issues[0].trend, 'new')
})
