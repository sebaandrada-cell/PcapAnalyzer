import { test } from 'node:test'
import assert from 'node:assert/strict'
import { translate } from './i18n.ts'
import { ALL_CLOSED, ALL_OPEN, isOpen, opened, pickUiStyle, toggled } from './uiStyle.ts'

test('the minimalist look is only used when it was chosen', () => {
  assert.equal(pickUiStyle('minimal'), 'minimal')
  assert.equal(pickUiStyle('full'), 'full')
  assert.equal(pickUiStyle(null), 'full')
  assert.equal(pickUiStyle('other'), 'full')
})

test('a fold opens and closes on its own', () => {
  const one = toggled(ALL_CLOSED, 'dns')
  assert.equal(isOpen(one, 'dns'), true)
  assert.equal(isOpen(one, 'http'), false)
  assert.equal(isOpen(toggled(one, 'dns'), 'dns'), false)
})

test('after opening them all, one can still be closed', () => {
  const state = toggled(ALL_OPEN, 'dns')
  assert.equal(isOpen(state, 'dns'), false)
  assert.equal(isOpen(state, 'http'), true)
})

test('going to a finding opens it and never closes one', () => {
  const state = opened(toggled(ALL_CLOSED, 'syn_rst'), ['syn_rst', 'dns_slow'])
  assert.equal(isOpen(state, 'syn_rst'), true)
  assert.equal(isOpen(state, 'dns_slow'), true)
  assert.equal(isOpen(opened(ALL_OPEN, ['dns_slow']), 'dns_slow'), true)
})

test('the texts of the look exist in both languages', () => {
  for (const key of ['settings.style', 'settings.full', 'settings.minimal', 'settings.minimalHint', 'fold.openAll',
    'fold.closeAll', 'packets.viewOptions', 'cookies.style']) {
    assert.notEqual(translate('es', key), key, `es ${key}`)
    assert.notEqual(translate('en', key), key, `en ${key}`)
  }
})
