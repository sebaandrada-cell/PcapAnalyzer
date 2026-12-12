import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { StreamGraph, StreamGraphDirection } from './api.ts'
import { chartRows, formatBps, mainDirection } from './streamGraph.ts'

const dir = (bytes: number): StreamGraphDirection => ({
  bytes, data_packets: 1, avg_bps: 0, max_in_flight: 0, retransmissions: 0,
  loss_pct: 0, window_full_pct: 0, zero_window: 0, verdict: 'few_data',
})

const graph = (ab: number, ba: number): StreamGraph => ({
  stream: 0, a: '10.0.0.1:40000', b: '10.0.0.2:443', start: 0, duration: 1, bucket_s: 0.5,
  a_to_b: dir(ab), b_to_a: dir(ba), window_scaling_unknown: false, truncated: false,
  points: [{ t: 0, ab_bps: 8, ba_bps: 80, ab_in_flight: 1, ba_in_flight: 10, ab_window: 100, ba_window: 1000, ab_retrans: 0, ba_retrans: 0 }],
})

test('the direction with more bytes leads', () => {
  assert.equal(mainDirection(graph(10, 100)), 'ba')
  assert.equal(mainDirection(graph(100, 10)), 'ab')
  assert.equal(mainDirection(graph(10, 10)), 'ab')
})

test('rows are seen from the sender', () => {
  assert.deepEqual(chartRows(graph(10, 100), 'ba')[0], { t: 0, sent: 80, back: 8, inFlight: 10, window: 1000 })
})

test('bit rates use decimal units', () => {
  assert.equal(formatBps(950, 'en'), '950 bit/s')
  assert.equal(formatBps(1_234_000, 'en'), '1.2 Mbit/s')
  assert.equal(formatBps(250_000_000, 'en'), '250 Mbit/s')
  assert.equal(formatBps(1_500_000, 'es'), '1,5 Mbit/s')
})
