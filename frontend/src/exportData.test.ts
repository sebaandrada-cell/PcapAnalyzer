import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Issue } from './api.ts'
import { cellText, exportFileName, issuesToCsv, recordsToCsv, rowsToCsv } from './exportData.ts'
import { translate } from './i18n.ts'

test('rows become CSV with CRLF, quoting and formula neutralising', () => {
  assert.equal(rowsToCsv([['a', 'b'], [1, 'x,y']]), 'a,b\r\n1,"x,y"\r\n')
  assert.equal(rowsToCsv([['=cmd()', '-1', 'say "hi"']]), `'=cmd(),'-1,"say ""hi"""\r\n`)
  assert.equal(rowsToCsv([[null, undefined]]), ',\r\n')
})

test('records use their keys as the header', () => {
  assert.equal(recordsToCsv([{ t: 0.5, sent: 100 }, { t: 1, sent: 0 }]), 't,sent\r\n0.5,100\r\n1,0\r\n')
  assert.equal(recordsToCsv([]), '')
})

test('the problem list exports what the UI shows, in the chosen language', () => {
  const issues: Issue[] = [{
    id: 'a', type: 'tcp_syn_rst', severity: 'critical', title: 'SYN con RST', title_en: 'SYN with RST',
    detail: 'detalle', detail_en: 'detail', conversation: '10.0.0.1:1 <-> 10.0.0.2:443',
    evidence: { stream_id: 1, dst_port: 443 },
  }]
  const es = issuesToCsv(issues, (key, params) => translate('es', key, params), 'es').split('\r\n')
  assert.equal(es[0], 'Gravedad,Familia,Problema,Detalle,Detector,Conversación,Filtro de visualización,Evidencia')
  assert.equal(es[1], 'Crítico,TCP,SYN con RST,detalle,tcp_syn_rst,10.0.0.1:1 <-> 10.0.0.2:443,tcp.stream eq 1,stream_id=1; dst_port=443')
  const en = issuesToCsv(issues, (key, params) => translate('en', key, params), 'en').split('\r\n')
  assert.ok(en[1].startsWith('Critical,TCP,SYN with RST,detail,'))
})

test('file names are safe and keep the capture name', () => {
  assert.equal(exportFileName('Problemas detectados', 'oficina 1.pcapng', 'csv'), 'problemas-detectados-oficina-1.csv')
  assert.equal(exportFileName('¿Red o servidor?', 'a.pcap.gz', 'png'), 'red-o-servidor-a.png')
  assert.equal(exportFileName('Gráfica TCP-stream-3', '', 'png'), 'grafica-tcp-stream-3.png')
  assert.equal(exportFileName('../../etc', '..', 'csv'), 'etc.csv')
  assert.equal(exportFileName('', '', 'csv'), 'export.csv')
})

test('cell text collapses whitespace', () => {
  assert.equal(cellText('  10.0.0.1\n  ⚠  '), '10.0.0.1 ⚠')
})

test('export texts exist in both languages', () => {
  for (const key of ['exportMenu.button', 'exportMenu.title', 'exportMenu.privacy', 'exportMenu.csvOf',
    'exportMenu.pngOf', 'exportMenu.packetsHint', 'exportMenu.issuesHint', 'exportMenu.working', 'exportMenu.failed',
    'exportMenu.colSeverity', 'exportMenu.colFamily', 'exportMenu.colTitle', 'exportMenu.colDetail',
    'exportMenu.colEvidence']) {
    const es = translate('es', key)
    const en = translate('en', key)
    assert.notEqual(es, key, `es ${key}`)
    assert.notEqual(en, key, `en ${key}`)
    assert.notEqual(es, en, key)
  }
})
