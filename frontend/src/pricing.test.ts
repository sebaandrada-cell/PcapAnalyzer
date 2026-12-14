import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EMPTY_USAGE, addUsage, estimateCostUsd } from './pricing.ts'

const usage = (u: Partial<typeof EMPTY_USAGE>) => ({ ...EMPTY_USAGE, ...u })

test('cost table', () => {
  const u = usage({ input_tokens: 1_000_000, output_tokens: 100_000, cache_read_tokens: 500_000 })
  assert.equal(estimateCostUsd(u, 'claude-opus-5-5'), 4 + 2 + 0.1)
  assert.equal(estimateCostUsd(u, 'claude-sonnet-5-5'), 2 + 1 + 0.05)
  assert.equal(estimateCostUsd(u, 'gpt-x'), null)
  assert.equal(estimateCostUsd(EMPTY_USAGE, 'claude-opus-5-5'), 0)
})

test('opus 5.5 prices: input 4, output 20, read 0.20, write 5m 5, write 1h 8', () => {
  const m = 'claude-opus-5-5'
  assert.equal(estimateCostUsd(usage({ input_tokens: 1_000_000 }), m), 4)
  assert.equal(estimateCostUsd(usage({ output_tokens: 1_000_000 }), m), 20)
  assert.equal(estimateCostUsd(usage({ cache_read_tokens: 1_000_000 }), m), 0.2)
  const w5 = usage({ cache_write_tokens: 1_000_000, cache_write_5m_tokens: 1_000_000 })
  assert.equal(estimateCostUsd(w5, m), 5)
  const w1 = usage({ cache_write_tokens: 1_000_000, cache_write_1h_tokens: 1_000_000 })
  assert.equal(estimateCostUsd(w1, m), 8)
})

test('cache writes the backend could not split are priced at the 5m rate', () => {
  const unsplit = usage({ cache_write_tokens: 1_000_000 })
  assert.equal(estimateCostUsd(unsplit, 'claude-opus-5-5'), 5)
  const mixed = usage({ cache_write_tokens: 1_000_000, cache_write_1h_tokens: 500_000 })
  assert.equal(estimateCostUsd(mixed, 'claude-opus-5-5'), 2.5 + 4)
})

test('longest prefix wins and old Opus 4 is not priced like 4.5+', () => {
  const u = usage({ input_tokens: 1_000_000 })
  assert.equal(estimateCostUsd(u, 'claude-opus-5'), 5)
  assert.equal(estimateCostUsd(u, 'claude-opus-4-8'), 5)
  assert.equal(estimateCostUsd(u, 'claude-opus-4-1'), 15)
  assert.equal(estimateCostUsd(u, 'claude-fable-5-2'), 8)
})

test('addUsage accumulates the TTL split', () => {
  const total = addUsage(usage({ cache_write_5m_tokens: 3, cache_write_1h_tokens: 4 }), { cache_write_1h_tokens: 6 })
  assert.equal(total.cache_write_5m_tokens, 3)
  assert.equal(total.cache_write_1h_tokens, 10)
})
