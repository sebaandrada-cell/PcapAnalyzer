import assert from 'node:assert/strict'
import { test } from 'node:test'
import { MIN_WAIT_MS, answerFilter, serviceLabel, servicePoints, waitTicks } from './responseTimes.ts'
import type { ServiceTiming } from './api.ts'

const point = (service: number, wait_ms: number) => ({ service, t: 1, wait_ms, stream_id: 2, frame: 30 })

test('points of one service, with a floor for the log scale', () => {
  const points = servicePoints([point(0, 0), point(1, 5), point(0, 40)], 0)
  assert.deepEqual(points.map((p) => p.wait), [MIN_WAIT_MS, 40])
  assert.equal(points[0].waitMs, 0)
})

test('ticks are the powers of ten around the data', () => {
  assert.deepEqual(waitTicks(servicePoints([point(0, 3), point(0, 2500)], 0)), [1, 10, 100, 1000, 10000])
  assert.deepEqual(waitTicks(servicePoints([point(0, 100)], 0)), [100, 1000])
  assert.deepEqual(waitTicks(servicePoints([point(0, 0)], 0)), [0.1, 1])
  assert.deepEqual(waitTicks([]), [1, 10])
})

test('labels and the filter behind a click', () => {
  const base = { server: '10.0.0.1', port: 443 } as ServiceTiming
  assert.equal(serviceLabel(base), '10.0.0.1:443')
  assert.equal(serviceLabel({ ...base, name: 'app.example' }), 'app.example:443')
  assert.equal(serviceLabel({ ...base, server: '2001:db8::1' }), '[2001:db8::1]:443')
  assert.equal(answerFilter(4, 50), 'tcp.stream == 4 && frame.number <= 60 && frame.number >= 1')
})
