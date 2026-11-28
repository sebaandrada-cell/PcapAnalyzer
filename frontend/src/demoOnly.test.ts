import { test } from 'node:test'
import assert from 'node:assert/strict'
import { demoOnlyDefault, isDemoOnly } from './demoOnly.ts'

test('a Vercel build is demo-only unless the flag says otherwise', () => {
  assert.equal(demoOnlyDefault({ VERCEL: '1' }), '1')
  assert.equal(demoOnlyDefault({ VERCEL: '1', VITE_DEMO_ONLY: '0' }), '0')
})

test('a self-hosted build keeps the dashboard', () => {
  assert.equal(demoOnlyDefault({}), undefined)
  assert.equal(demoOnlyDefault({ VITE_DEMO_ONLY: '1' }), '1')
})

test('only the exact flag 1 turns demo-only on', () => {
  assert.equal(isDemoOnly('1'), true)
  for (const flag of [undefined, '', '0', 'true']) assert.equal(isDemoOnly(flag), false, String(flag))
})
