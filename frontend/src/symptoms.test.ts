import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Issue } from './api.ts'
import { translate } from './i18n.ts'
import { SYMPTOMS, directMatches, isSymptom, sortForSymptom, symptomRelevance } from './symptoms.ts'

const issue = (id: string, type: string, severity: Issue['severity'] = 'warning'): Issue => ({
  id, type, severity, title: type, detail: '', conversation: null, evidence: {},
})

test('relevance follows the symptom', () => {
  assert.equal(symptomRelevance('slow', 'tcp_retransmissions'), 2)
  assert.equal(symptomRelevance('slow', 'dns_slow'), 2)
  assert.equal(symptomRelevance('slow', 'tcp_syn_rst'), 0)
  assert.equal(symptomRelevance('noConnect', 'tcp_syn_rst'), 2)
  assert.equal(symptomRelevance('noConnect', 'dns_nxdomain'), 2)
  assert.equal(symptomRelevance('noConnect', 'dns_slow'), 1)
  assert.equal(symptomRelevance('vpn', 'ike_no_response'), 2)
  assert.equal(symptomRelevance('vpn', 'mss_not_clamped'), 2)
  assert.equal(symptomRelevance('voip', 'rtp_one_way'), 2)
  assert.equal(symptomRelevance('wifi', 'eap_failure'), 2)
  assert.equal(symptomRelevance('wifi', 'port_scan'), 0)
})

test('sorting puts direct matches first, then severity, keeping order otherwise', () => {
  const issues = [
    issue('a', 'tcp_syn_rst', 'critical'),
    issue('b', 'tcp_retransmissions', 'warning'),
    issue('c', 'port_scan', 'info'),
    issue('d', 'tcp_zero_window', 'critical'),
  ]
  assert.deepEqual(sortForSymptom(issues, 'slow').map((i) => i.id), ['d', 'b', 'a', 'c'])
  assert.deepEqual(sortForSymptom(issues, null).map((i) => i.id), ['a', 'd', 'b', 'c'])
  assert.equal(directMatches(issues, 'slow'), 2)
  assert.equal(directMatches(issues, 'voip'), 0)
})

test('every symptom has its texts in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const symptom of SYMPTOMS) {
      for (const field of ['label', 'where', 'what']) {
        const key = `symptoms.${symptom}.${field}`
        assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
      }
    }
  }
  assert.ok(isSymptom('vpn'))
  assert.ok(!isSymptom('other'))
})
