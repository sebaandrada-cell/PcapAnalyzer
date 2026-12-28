import { test } from 'node:test'
import assert from 'node:assert/strict'
import { pickInitialLang, translate } from './i18n.ts'

test('the stored language choice is kept', () => {
  assert.equal(pickInitialLang('es'), 'es')
  assert.equal(pickInitialLang('en'), 'en')
})

test('without a valid stored choice the app opens in English', () => {
  assert.equal(pickInitialLang(null), 'en')
  assert.equal(pickInitialLang('fr'), 'en')
})

test('API fallback messages exist in both languages', () => {
  for (const key of ['api.analysisFailed', 'api.analysisTimeout', 'api.reportFailed',
    'api.sessionDeleteFailed', 'api.emptyResponse', 'api.httpError']) {
    const es = translate('es', key, { status: 500 })
    const en = translate('en', key, { status: 500 })
    assert.notEqual(es, key, `es ${key}`)
    assert.notEqual(en, key, `en ${key}`)
    assert.notEqual(es, en, key)
  }
})

test('legal texts exist in both languages', () => {
  for (const key of ['privacy.title', 'privacy.ownerMissing', 'privacy.visit', 'privacy.contact', 'privacy.basis',
    'privacy.recipients', 'privacy.retention', 'privacy.rights', 'privacy.software', 'privacy.terms',
    'cookies.contactPublic', 'cookies.contactSelfHosted', 'cookies.turnstile', 'investigation.aiNotice']) {
    const es = translate('es', key)
    const en = translate('en', key)
    assert.notEqual(es, key, `es ${key}`)
    assert.notEqual(en, key, `en ${key}`)
    assert.notEqual(es, en, key)
  }
})

test('network location texts exist in both languages', () => {
  for (const key of ['netLocation.title', 'netLocation.portOf', 'netLocation.vlan', 'netLocation.portDescription',
    'netLocation.mgmt', 'netLocation.announcements', 'netLocation.announcementsOne', 'netLocation.several',
    'netLocation.noNeighbors', 'netLocation.gateway', 'netLocation.gatewayShare', 'netLocation.matchesDhcp',
    'netLocation.mismatch', 'netLocation.dhcp', 'netLocation.router', 'netLocation.dns',
    'limits.network_location']) {
    const es = translate('es', key)
    const en = translate('en', key)
    assert.notEqual(es, key, `es ${key}`)
    assert.notEqual(en, key, `en ${key}`)
  }
})

test('network or server texts exist in both languages', () => {
  for (const key of ['netapp.title', 'netapp.sub', 'netapp.lead', 'netapp.colServer', 'netapp.colProtocols',
    'netapp.colNetwork', 'netapp.colResponse', 'netapp.colP95', 'netapp.colVerdict', 'netapp.samples',
    'netapp.leadVerdict.server', 'netapp.leadVerdict.network', 'netapp.leadVerdict.both',
    'netapp.verdict.server', 'netapp.verdict.network', 'netapp.verdict.both', 'netapp.verdict.fast',
    'netapp.verdict.unknown', 'limits.response_split']) {
    assert.notEqual(translate('es', key), key, `es ${key}`)
    assert.notEqual(translate('en', key), key, `en ${key}`)
  }
})

test('the unreadable frames note of the two capture points names the point and the frames', () => {
  for (const lang of ['es', 'en'] as const) {
    const text = translate(lang, 'twoPoints.unreadable', { point: 'B', frames: '3, 7' })
    assert.match(text, / B: 3, 7\./)
  }
})
