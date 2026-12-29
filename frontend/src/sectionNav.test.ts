import { test } from 'node:test'
import assert from 'node:assert/strict'
import { translate } from './i18n.ts'
import { PRESENTED_TABS, reportTabs, validTab } from './sectionNav.ts'

test('the comparison tab only exists with a reference capture', () => {
  assert.deepEqual(reportTabs(false), ['summary', 'issues', 'investigation', 'traffic', 'packets', 'tools'])
  assert.deepEqual(reportTabs(true).filter((tab) => !reportTabs(false).includes(tab)), ['compare'])
})

test('an entry of another report or of an older version opens the summary', () => {
  assert.equal(validTab('packets', reportTabs(false)), 'packets')
  assert.equal(validTab('compare', reportTabs(false)), 'summary')
  assert.equal(validTab(null, reportTabs(true)), 'summary')
  assert.equal(validTab('expert', reportTabs(true)), 'summary')
})

test('every tab has a name in both languages and presentation mode uses real tabs', () => {
  for (const tab of reportTabs(true)) {
    for (const lang of ['es', 'en'] as const) assert.notEqual(translate(lang, `nav.${tab}`), `nav.${tab}`)
  }
  for (const tab of PRESENTED_TABS) assert.ok(reportTabs(false).includes(tab))
})
