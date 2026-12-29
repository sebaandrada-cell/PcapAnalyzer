import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { PacketRow, TimeSeriesPoint } from './api.ts'
import {
  MAX_POINTS, busiest, clampRange, framesFilter, intervalFor, momentLabel, pointsFromRows, pointsFromSeries,
  pointsFromWindow, spanLabel, trafficSource, widthOf, zoomed,
} from './trafficView.ts'

const row = (number: number, time: number, analysis: string[] = []) => ({ number, time, length: 100, analysis }) as unknown as PacketRow
const total = (points: { packets: number }[]) => points.reduce((sum, p) => sum + p.packets, 0)

test('interval: 1-2-5 steps, never too many points', () => {
  assert.equal(intervalFor(240), 1)
  assert.equal(intervalFor(60), 0.5)
  assert.equal(intervalFor(0.024), 0.0001)
  for (const span of [0.001, 0.37, 1, 59, 3601, 90000]) assert.ok(span / intervalFor(span) <= MAX_POINTS + 1e-6)
})

test('source: list, then per-second series, then server', () => {
  assert.equal(trafficSource([0, 5], true, true), 'rows')
  assert.equal(trafficSource([0, 3600], false, true), 'series')
  assert.equal(trafficSource([0, 5], false, true), 'server')
  assert.equal(trafficSource([0, 5], false, false), 'series')
})

test('rows: every packet once, silence drawn as zero, last packet included', () => {
  const points = pointsFromRows([row(1, 0), row(2, 0.1, ['retransmission']), row(3, 10)], [0, 10])
  assert.equal(total(points), 3)
  assert.equal(points.filter((p) => p.packets === 0).length, points.length - 3)
  assert.equal(points.reduce((sum, p) => sum + p.retransmissions, 0), 1)
  assert.equal(points[points.length - 1].last, 3)
})

test('series: gaps filled and old results without frames still work', () => {
  const series = [{ t: 0, packets: 4, bytes: 9, retransmissions: 0 }, { t: 9, packets: 2, bytes: 5, retransmissions: 1 }]
  const points = pointsFromSeries(series as TimeSeriesPoint[], [0, 9.5])
  assert.equal(points.length, 10)
  assert.equal(total(points), 6)
  assert.equal(points[0].first, 0)
  assert.equal(widthOf(points, [0, 9.5]), 1)
})

test('server window', () => {
  const points = pointsFromWindow({
    start: 3, end: 3.024, width: 0.0001, truncated: false,
    buckets: [{ t: 3.0002, packets: 9, bytes: 1, retransmissions: 0, first_frame: 5, last_frame: 13 }],
  })
  assert.equal(points.length, 240)
  assert.equal(points[2].packets, 9)
  assert.equal(framesFilter(points[2]), 'frame.number >= 5 && frame.number <= 13')
  assert.ok(Math.abs(busiest(points, [3, 3.024]) - 3.00025) < 1e-9)
})

test('zoom stays inside the capture and never below a millisecond', () => {
  assert.deepEqual(zoomed([0, 100], 0.5, 5, 100), [0, 50])
  assert.deepEqual(zoomed([0, 50], 4, 25, 100), [0, 100])
  const tiny = clampRange(5, 5.00001, 100)
  assert.ok(Math.abs(tiny[1] - tiny[0] - 0.001) < 1e-9)
})

test('labels', () => {
  assert.deepEqual([spanLabel(1), spanLabel(0.02), spanLabel(0.0005)], ['1 s', '20 ms', '500 µs'])
  assert.equal(momentLabel(3.00241, 0.02), '3.002 s')
  assert.equal(momentLabel(120, 300), '120 s')
})
