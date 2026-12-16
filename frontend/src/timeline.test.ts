import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult } from './api.ts'
import type { LogEntry } from './firewallLogs.ts'
import { TIMELINE_MAX_FIREWALL, buildTimeline, entryFlow } from './timeline.ts'

const T0 = 1765880000

const result = {
  summary: { start_time_epoch: T0, end_time_epoch: T0 + 60 },
  conversations: {
    tcp: [{ stream_id: 3, src: '10.0.0.5', src_port: 51000, dst: '10.0.0.9', dst_port: 445, start_time_epoch: T0 + 10, retransmissions: 0 }],
    udp: [{ stream_id: 1, src: '10.0.0.5', src_port: 53000, dst: '10.0.0.53', dst_port: 53, start_time_epoch: T0 + 20 }],
    top_talkers: [],
  },
  issues: [
    { id: 'a', type: 'tcp_syn_rst', severity: 'critical', title: 'SYN con RST', title_en: 'SYN with RST', detail: '',
      conversation: '10.0.0.5:51000 <-> 10.0.0.9:445', evidence: { stream_id: 3 } },
    { id: 'b', type: 'dns_slow', severity: 'warning', title: 'DNS lento', detail: '',
      conversation: '10.0.0.5:53000 <-> 10.0.0.53:53', evidence: {} },
    { id: 'c', type: 'ip_fragmentation_high', severity: 'warning', title: 'Fragmentación', detail: '', conversation: null, evidence: {} },
  ],
} as unknown as AnalysisResult

const entry = (over: Partial<LogEntry>): LogEntry => ({
  kind: 'traffic', time: T0 + 11, zoned: true, proto: 6, src: '10.0.0.5', sport: 51000, dst: '10.0.0.9', dport: 445,
  natSrc: null, natSport: null, natDst: null, natDport: null, action: 'deny', rawAction: 'deny', rule: '0',
  implicit: true, endReason: null, rcvdPackets: null, detail: null, subtype: null, peer: null, ...over,
})

test('capture findings are placed on their conversation and firewall lines next to them', () => {
  const timeline = buildTimeline(result, [entry({})], 0, 'en')
  assert.deepEqual(timeline.events.map((e) => `${e.source}:${e.code}@${e.t - T0}`),
    ['capture:tcp_syn_rst@10', 'firewall:deny@11', 'capture:dns_slow@20'])
  assert.equal(timeline.events[0].label, 'SYN with RST')
  assert.equal(timeline.events[0].streamId, 3)
  assert.equal(timeline.events[2].streamId, null)
  assert.equal(timeline.untimed, 1)
  assert.equal(timeline.events[1].label, 'deny (0)')
  assert.equal(timeline.axisStart, T0)
  assert.equal(timeline.axisEnd, T0 + 60)
})

test('unzoned lines take the firewall offset; far lines are counted, not shown', () => {
  // Palo Alto local time UTC+1: 11:00:11 local is 10:00:11 UTC.
  const local = entry({ zoned: false, time: T0 + 11 + 3600 })
  const far = entry({ time: T0 + 86400 })
  const timeline = buildTimeline(result, [local, far, entry({ time: null })], 1)
  assert.equal(timeline.unzoned, 1)
  assert.equal(timeline.outside, 1)
  assert.ok(timeline.events.some((e) => e.source === 'firewall' && e.t === T0 + 11))
})

test('too many lines keep the non-allow ones', () => {
  const lots = Array.from({ length: TIMELINE_MAX_FIREWALL + 50 }, () => entry({ action: 'allow', time: T0 + 30 }))
  lots.push(entry({ action: 'deny', time: T0 + 40 }))
  const timeline = buildTimeline(result, lots, 0)
  const firewall = timeline.events.filter((e) => e.source === 'firewall')
  assert.equal(firewall.length, 1)
  assert.equal(timeline.dropped, TIMELINE_MAX_FIREWALL + 50)
  assert.equal(entryFlow(entry({ sport: null })), '10.0.0.5 → 10.0.0.9:445')
})
