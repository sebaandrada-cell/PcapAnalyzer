import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ConnectionTiming } from './api.ts'
import { connectionFilter, connectionLabel, longestPhase, segments } from './waterfall.ts'

const row = (over: Partial<ConnectionTiming> = {}): ConnectionTiming => ({
  stream_id: 3, client: '10.0.0.10', server: '10.0.1.20', port: 443, name: null, start_s: 1,
  dns_ms: null, connect_ms: 20, tls_ms: 80, wait_ms: 700, receive_ms: 0, total_ms: 800,
  answers: 2, slowest_frame: 9, outcome: 'ok', ...over,
})

test('a bar has only the phases that took time, on a shared scale', () => {
  assert.deepEqual(segments(row(), 1600).map((s) => [s.phase, s.width]),
    [['connect', 1.25], ['tls', 5], ['wait', 43.75]])
  assert.deepEqual(segments(row({ connect_ms: 0, tls_ms: null, wait_ms: null }), 0), [])
})

test('the longest phase, even when nothing was measured', () => {
  assert.equal(longestPhase(row()), 'wait')
  assert.equal(longestPhase(row({ dns_ms: 900 })), 'dns')
  assert.equal(longestPhase(row({ connect_ms: 0, tls_ms: null, wait_ms: null, receive_ms: null })), 'connect')
})

test('label and filter', () => {
  assert.equal(connectionLabel(row({ name: 'app.example.com' })), 'app.example.com:443')
  assert.equal(connectionLabel(row({ server: '2001:db8::1' })), '[2001:db8::1]:443')
  assert.equal(connectionFilter(row()), 'tcp.stream == 3')
})
