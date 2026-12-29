import { test } from 'node:test'
import assert from 'node:assert/strict'
import { releaseToAnnounce } from './updateNotice.ts'
import { translate } from './i18n.ts'

const url = 'https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.13.0'
const status = { enabled: true, current: '1.12.0', newer: '1.13.0', url }

test('a newer release is announced', () => {
  assert.deepEqual(releaseToAnnounce(status, null), { version: '1.13.0', url })
})

test('nothing to announce when up to date or unknown', () => {
  assert.equal(releaseToAnnounce({ ...status, newer: null, url: null }, null), null)
  assert.equal(releaseToAnnounce(null, null), null)
  assert.equal(releaseToAnnounce({}, null), null)
})

test('a skipped release stays hidden, the next one does not', () => {
  assert.equal(releaseToAnnounce(status, '1.13.0'), null)
  assert.equal(releaseToAnnounce(status, '1.12.5')?.version, '1.13.0')
})

test('only links to the releases of the project', () => {
  assert.equal(releaseToAnnounce({ ...status, url: 'javascript:alert(1)' }, null), null)
})

test('the texts exist in both languages', () => {
  for (const key of ['title', 'current', 'get', 'how', 'stop', 'unpack', 'env', 'start', 'git', 'kept', 'off', 'skip']) {
    const params = { version: '1.13.0', current: '1.12.0' }
    const es = translate('es', `update.${key}`, params)
    const en = translate('en', `update.${key}`, params)
    assert.notEqual(es, `update.${key}`)
    assert.notEqual(en, `update.${key}`)
    assert.notEqual(es, en)
  }
})
