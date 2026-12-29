import assert from 'node:assert/strict'
import { test } from 'node:test'
import { nextTab, panelId, tabId } from './tabs.ts'

const tabs = ['a', 'b', 'c'] as const

test('arrows go round, Home and End go to the ends', () => {
  assert.equal(nextTab('ArrowRight', tabs, 'a'), 'b')
  assert.equal(nextTab('ArrowRight', tabs, 'c'), 'a')
  assert.equal(nextTab('ArrowLeft', tabs, 'a'), 'c')
  assert.equal(nextTab('Home', tabs, 'c'), 'a')
  assert.equal(nextTab('End', tabs, 'a'), 'c')
})

test('other keys are left alone', () => {
  for (const key of ['Tab', 'Enter', 'ArrowDown', 'x']) assert.equal(nextTab(key, tabs, 'a'), null)
})

test('a tab and its panel have different ids', () => {
  assert.notEqual(tabId('report', 'a'), panelId('report', 'a'))
})
