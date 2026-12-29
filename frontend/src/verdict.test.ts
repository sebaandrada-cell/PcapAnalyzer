import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult, Issue } from './api.ts'
import { translate } from './i18n.ts'
import { GUIDES } from './issueGuide.ts'
import { buildVerdict, conversationTarget } from './verdict.ts'
import { buildNetworkMap, captureHost, issueAddresses } from './networkMap.ts'
import { issueMarks } from './chartMarks.ts'

const issue = (id: string, type: string, severity: Issue['severity'], conversation: string | null = null,
  evidence: Record<string, unknown> = {}): Issue => ({ id, type, severity, title: type, detail: '', conversation, evidence })

const base = (issues: Issue[], verdict: 'good' | 'fair' | 'poor' = 'good') => ({
  summary: { packets: 500, start_time_epoch: 1765880000, end_time_epoch: 1765880060 },
  capture_quality: { verdict },
  conversations: {
    tcp: [
      { stream_id: 0, src: '10.0.0.5', src_port: 50000, dst: '10.2.0.8', dst_port: 445, bytes: 4000, start_time_epoch: 1765880010, retransmissions: 0 },
      { stream_id: 1, src: '10.0.0.5', src_port: 50001, dst: '93.184.216.34', dst_port: 443, bytes: 90000, start_time_epoch: 1765880020, retransmissions: 3 },
      { stream_id: 2, src: '10.0.0.5', src_port: 50002, dst: '93.184.216.34', dst_port: 443, bytes: 1000, start_time_epoch: 1765880030, retransmissions: 0 },
    ],
    udp: [{ stream_id: 0, src: '10.0.0.5', src_port: 53000, dst: '10.0.0.1', dst_port: 53, bytes: 300, start_time_epoch: 1765880001 }],
    top_talkers: [],
  },
  network_location: {
    neighbors: [{ name: 'sw-p2', port: 'Gi1/0/7', vlan: 20 }],
    gateway: { ip: '10.0.0.1', mac: 'aa:bb:cc:dd:ee:ff' }, dhcp_routers: [], dhcp_dns_servers: [],
  },
  resolved_names: [{ address: '93.184.216.34', name: 'erp.example.com' }],
  issues,
}) as unknown as AnalysisResult

test('a critical block is a high-confidence verdict naming the server', () => {
  const v = buildVerdict(base([issue('a', 'tcp_syn_rst', 'critical', '10.0.0.5:50000 <-> 10.2.0.8:445', { stream_id: 0 })]), null)
  assert.equal(v.key, 'verdict.guide.tcpBlocked')
  assert.equal(v.target, '10.2.0.8:445')
  assert.equal(v.confidence, 'high')
  assert.match(translate('es', v.key, { target: v.target! }), /10\.2\.0\.8:445/)
})

test('poor quality, a symptom that does not fit and many problems lower the confidence', () => {
  const crit = issue('a', 'tcp_syn_rst', 'critical', '10.0.0.5:50000 <-> 10.2.0.8:445')
  assert.equal(buildVerdict(base([crit], 'poor'), null).confidence, 'medium')
  const off = buildVerdict(base([crit]), 'wifi')
  assert.equal(off.confidence, 'medium')
  assert.ok(off.reasons.includes('symptom'))
  const many = buildVerdict(base([crit, issue('b', 'dns_slow', 'warning'), issue('c', 'mss_not_clamped', 'warning'),
    issue('d', 'wifi_retries', 'warning')]), null)
  assert.equal(many.confidence, 'medium')
  assert.equal(many.others, 3)
})

test('the symptom picks the headline; no findings is a clean verdict', () => {
  const v = buildVerdict(base([issue('a', 'tcp_syn_rst', 'critical'), issue('b', 'tcp_retransmissions', 'warning', '10.0.0.5:50001 <-> 93.184.216.34:443')]), 'slow')
  assert.equal(v.key, 'verdict.guide.tcpLoss')
  assert.equal(v.confidence, 'medium')
  const clean = buildVerdict(base([]), null)
  assert.equal(clean.key, 'verdict.clean')
  assert.equal(clean.issue, null)
  assert.equal(conversationTarget('10.0.0.1'), '10.0.0.1')
  assert.equal(conversationTarget(null), null)
})

test('every guide has a verdict sentence and every reason a text, in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const guide of GUIDES) {
      const key = `verdict.guide.${guide}`
      assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
    }
    for (const reason of ['qualityPoor', 'qualityFair', 'symptom', 'many', 'onlyInfo', 'fewPackets']) {
      assert.notEqual(translate(lang, `verdict.why.${reason}`), `verdict.why.${reason}`)
    }
  }
})

test('the map finds the captured host, the gateway, the switch and the worst link', () => {
  const result = base([
    issue('a', 'tcp_syn_rst', 'critical', '10.0.0.5:50000 <-> 10.2.0.8:445'),
    issue('b', 'tcp_retransmissions', 'warning', '10.0.0.5:50001 <-> 93.184.216.34:443'),
  ])
  assert.equal(captureHost(result), '10.0.0.5')
  const map = buildNetworkMap(result)!
  assert.equal(map.host, '10.0.0.5')
  assert.deepEqual(map.switchPort, { name: 'sw-p2', port: 'Gi1/0/7', vlan: 20 })
  assert.equal(map.gateway?.ip, '10.0.0.1')
  // The gateway as DNS server is not drawn again as a peer; problem links first.
  assert.deepEqual(map.peers.map((p) => [p.ip, p.severity, p.internal]), [
    ['10.2.0.8', 'critical', true],
    ['93.184.216.34', 'warning', false],
  ])
  assert.equal(map.peers[1].name, 'erp.example.com')
  assert.equal(map.peers[1].conversations, 2)
  assert.deepEqual([...issueAddresses(issue('x', 't', 'info', null, { router: '10.0.0.254', n: 3 }))], ['10.0.0.254'])
})

test('findings become chart marks at their own time', () => {
  const result = base([
    issue('a', 'tcp_syn_rst', 'critical', '10.0.0.5:50000 <-> 10.2.0.8:445', { stream_id: 0 }),
    issue('b', 'tcp_retransmissions', 'warning', null, { stream_id: 1 }),
    issue('c', 'mss_low', 'info', null, { stream_id: 1 }),
    issue('d', 'port_scan', 'warning'),
  ])
  const marks = issueMarks(result, 'es')
  assert.deepEqual(marks.map((m) => [m.t, m.severity]), [[10, 'critical'], [20, 'warning'], [20, 'info']])
})

test('a failure outside the capture lowers the confidence', () => {
  const base = { capture_quality: { verdict: 'good' }, summary: { packets: 500 }, issues: [] } as unknown as AnalysisResult
  const clean = buildVerdict(base, null, true)
  assert.deepEqual([clean.confidence, clean.reasons], ['low', ['moment']])
  const issue = { id: '1', type: 'tcp_syn_rst', severity: 'critical', title: '', detail: '', conversation: null, evidence: {} }
  const blocked = buildVerdict({ ...base, issues: [issue] } as unknown as AnalysisResult, null, true)
  assert.deepEqual([blocked.confidence, blocked.reasons], ['medium', ['moment']])
})
