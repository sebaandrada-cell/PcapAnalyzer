import { NEXT_STEP_KEYS, nextStepEn, nextStepEs } from './nextSteps.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Issue, Severity } from './api.ts'
import {
  CATEGORIES,
  GUIDES,
  GUIDE_STEPS,
  categoryCounts,
  commonTitle,
  evidenceRows,
  filterIssues,
  groupIssues,
  issueCategory,
  issueGuide,
  severityCounts,
} from './issueGuide.ts'
import { translate } from './i18n.ts'

const issue = (id: string, type: string, severity: Severity, evidence: Record<string, unknown> = {}): Issue => ({
  id, type, severity, title: id, detail: '', conversation: null, evidence,
})

// Every issue type the backend detectors can emit, read from their source.
function backendIssueTypes(): string[] {
  const dir = join(import.meta.dirname, '..', '..', 'backend', 'app', 'detectors')
  const types = new Set<string>()
  for (const file of readdirSync(dir).filter((name) => name.endsWith('.py'))) {
    for (const match of readFileSync(join(dir, file), 'utf8').matchAll(/\btype="([a-z0-9_]+)"/g)) types.add(match[1])
  }
  return [...types]
}

test('every backend issue type has a family and a guide', () => {
  const types = backendIssueTypes()
  assert.ok(types.length >= 60, `only ${types.length} types found`)
  for (const type of types) {
    assert.notEqual(issueCategory(type), 'other', `${type} has no family`)
    assert.notEqual(issueGuide(type), 'generic', `${type} has no guide`)
  }
})

test('families and guides of well-known types', () => {
  assert.equal(issueCategory('tcp_syn_rst'), 'tcp')
  assert.equal(issueGuide('tcp_syn_rst'), 'tcpBlocked')
  assert.equal(issueGuide('tcp_retransmissions'), 'tcpLoss')
  assert.equal(issueGuide('tcp_zero_window'), 'tcpReceiver')
  assert.equal(issueCategory('pmtud_blackhole'), 'ip')
  assert.equal(issueGuide('pmtud_blackhole'), 'mtu')
  assert.equal(issueCategory('esp_one_way'), 'vpn')
  assert.equal(issueGuide('esp_one_way'), 'vpn')
  assert.equal(issueCategory('eapol_start_unanswered'), 'auth')
  assert.equal(issueGuide('windows_logon_failure'), 'windows')
  assert.equal(issueCategory('dhcp_rogue_server'), 'dhcp')
  assert.equal(issueGuide('dhcp_rogue_server'), 'rogue')
  assert.equal(issueGuide('ip_fragment_overlap'), 'security')
  assert.equal(issueCategory('quic_blocked'), 'services')
  assert.equal(issueGuide('saas_ssl_inspection'), 'services')
  assert.equal(issueCategory('http_proxy_auth'), 'http')
  assert.equal(issueGuide('http_proxy_auth'), 'services')
  assert.equal(issueGuide('asymmetric_route'), 'routing')
  assert.equal(issueCategory('ntp_clock_offset'), 'services')
  assert.equal(issueGuide('ntp_clock_offset'), 'time')
  assert.equal(issueCategory('something_new'), 'other')
  assert.equal(issueGuide('something_new'), 'generic')
})

test('every family and guide is translated in both languages', () => {
  for (const category of CATEGORIES) {
    for (const lang of ['es', 'en'] as const) {
      const key = `issues.category.${category}`
      assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
    }
  }
  for (const guide of GUIDES) {
    const keys = [`issueGuide.${guide}.why`, `issueGuide.${guide}.owner`]
    keys.push(...NEXT_STEP_KEYS.map((key) => `nextStep.${guide}.${key}`))
    for (let step = 1; step <= GUIDE_STEPS; step++) keys.push(`issueGuide.${guide}.steps.${step}`)
    for (const key of keys) {
      const es = translate('es', key)
      const en = translate('en', key)
      assert.notEqual(es, key, `es ${key}`)
      assert.notEqual(en, key, `en ${key}`)
      assert.notEqual(es, en, key)
    }
  }
})

test('new list, nav and metric texts exist in both languages', () => {
  for (const key of ['issues.view', 'issues.viewGuided', 'issues.viewExpert', 'issues.viewGuidedHint',
    'issues.viewExpertHint', 'issues.stepsTitle', 'issues.technicalTitle', 'issues.ownerTitle', 'issues.filterTitle',
    'issues.noFilter', 'issues.noMatch', 'issues.clearFilters', 'issues.filterLabel', 'issues.categoryLabel',
    'issues.allFamilies', 'nav.label', 'nav.summary', 'nav.issues', 'nav.investigation', 'nav.traffic',
    'nav.packets', 'nav.tools', 'nav.compare', 'topIssues.title', 'topIssues.all', 'metrics.problemsGo']) {
    const es = translate('es', key)
    const en = translate('en', key)
    assert.notEqual(es, key, `es ${key}`)
    assert.notEqual(en, key, `en ${key}`)
    assert.notEqual(es, en, key)
  }
  assert.equal(translate('es', 'issues.showing', { shown: 3, total: 8 }), 'Mostrando 3 de 8')
  assert.equal(translate('en', 'nav.issuesCount', { n: 8, critical: 1 }), '8 problems, 1 critical')
})

const sample = [
  issue('w1', 'dns_slow', 'warning'),
  issue('i1', 'mss_low', 'info'),
  issue('c1', 'tcp_syn_rst', 'critical'),
  issue('w2', 'tcp_retransmissions', 'warning'),
]

test('severity and family counts', () => {
  assert.deepEqual(severityCounts(sample), { critical: 1, warning: 2, info: 1 })
  assert.deepEqual(severityCounts([]), { critical: 0, warning: 0, info: 0 })
  assert.deepEqual(categoryCounts(sample), [['tcp', 2], ['dns', 1], ['ip', 1]])
})

test('filtering keeps the most severe first and the original order within a severity', () => {
  assert.deepEqual(filterIssues(sample, { severity: null, category: null }).map((i) => i.id), ['c1', 'w1', 'w2', 'i1'])
  assert.deepEqual(filterIssues(sample, { severity: 'warning', category: null }).map((i) => i.id), ['w1', 'w2'])
  assert.deepEqual(filterIssues(sample, { severity: null, category: 'tcp' }).map((i) => i.id), ['c1', 'w2'])
  assert.deepEqual(filterIssues(sample, { severity: 'info', category: 'tcp' }), [])
})

test('evidence rows are plain text, rounded and clipped', () => {
  const rows = evidenceRows({
    stream_id: 3,
    latency_ms: 700.4567,
    flag: true,
    missing: null,
    names: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'],
    samples: [{ src: '10.0.0.1', fragments_seen: 2 }],
    long: 'x'.repeat(500),
  })
  const byKey = Object.fromEntries(rows.map((row) => [row.key, row.value]))
  assert.equal(byKey.stream_id, '3')
  assert.equal(byKey.latency_ms, '700.46')
  assert.equal(byKey.flag, 'true')
  assert.equal(byKey.missing, '—')
  assert.equal(byKey.names, 'a, b, c, d, e, f (+2)')
  assert.equal(byKey.samples, 'src=10.0.0.1 fragments_seen=2')
  assert.equal(byKey.long.length, 160)
  assert.ok(byKey.long.endsWith('…'))
})

test('confirm and discard read as the end of a sentence', () => {
  // "Confirmed if ..." / "Se confirma si ...": lower case, one idea, a full stop.
  for (const texts of [nextStepEs, nextStepEn]) {
    for (const [guide, step] of Object.entries(texts)) {
      for (const text of [step.confirm, step.discard, step.capture]) {
        assert.match(text, /^[^A-ZÁÉÍÓÚ«].*\.$|^(UDP|ARP) .*\.$/, `${guide}: ${text}`)
      }
      assert.match(step.test, /\.$/, guide)
    }
  }
})

test('repeated findings form one group, placed where the first one was', () => {
  const groups = groupIssues([
    issue('a', 'dns_slow', 'warning'),
    issue('b', 'tcp_retransmissions', 'warning'),
    issue('c', 'dns_slow', 'critical'),
    issue('d', 'tls_alert', 'info'),
  ])
  assert.deepEqual(groups.map((g) => [g.type, g.severity, g.issues.map((i) => i.id)]), [
    ['dns_slow', 'critical', ['a', 'c']],
    ['tcp_retransmissions', 'warning', ['b']],
    ['tls_alert', 'info', ['d']],
  ])
  assert.deepEqual(groupIssues([]), [])
})

test('the group title keeps what the titles share and drops the values', () => {
  const same = (...titles: string[]) => commonTitle(titles)
  assert.equal(same('Retransmisiones TCP elevadas (22.2%)', 'Retransmisiones TCP elevadas (42.9%)'), 'Retransmisiones TCP elevadas')
  assert.equal(same('DNS SERVFAIL del servidor 10.0.0.1 (3)', 'DNS SERVFAIL del servidor 10.0.0.2 (1)'), 'DNS SERVFAIL')
  assert.equal(same('Slow TCP handshakes to 10.0.0.1:443 (3, up to 90 ms)', 'Slow TCP handshakes to 10.0.0.2:80 (4, up to 80 ms)'), 'Slow TCP handshakes')
  assert.equal(same('Audio y vídeo de Teams bloqueados por UDP', 'Audio y vídeo de Zoom bloqueados por UDP'), 'Audio y vídeo bloqueados por UDP')
  assert.equal(same('10.0.0.1:80 tarda en responder', '10.0.0.2:81 tarda en responder'), 'Tarda en responder')
  assert.equal(same('IP anunciada por varias MACs: 10.0.0.1', 'IP anunciada por varias MACs: 10.0.0.2'), 'IP anunciada por varias MACs')
  assert.equal(same('SYN respondido con RST inmediato', 'SYN respondido con RST inmediato'), 'SYN respondido con RST inmediato')
  assert.equal(same('Túnel A renegociado 3 veces (cada 9 s)', 'Túnel B renegociado 4 veces (cada 8 s)'), null)
  assert.equal(same(), null)
})

test('group texts exist in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const key of ['cases', 'moreCases', 'fewerCases', 'inGroups']) {
      assert.notEqual(translate(lang, `issues.${key}`), `issues.${key}`)
    }
  }
})
