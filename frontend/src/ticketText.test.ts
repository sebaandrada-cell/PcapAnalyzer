import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult, Issue, TcpConversation } from './api.ts'
import { translate } from './i18n.ts'
import { ASK_KINDS, askKind, buildTicketText, maskPrivateIps, mdEscape, oneLine, utcStamp } from './ticketText.ts'

const conv: TcpConversation = {
  stream_id: 4, src: '10.0.0.5', src_port: 51000, dst: '203.0.113.10', dst_port: 443, packets: 120, bytes: 90000,
  bytes_src_to_dst: 2000, bytes_dst_to_src: 88000, start_time_epoch: 1765880000, end_time_epoch: 1765880010,
  duration_seconds: 10, retransmissions: 9, retransmission_pct: 7.5, zero_window_events: 0, mss_client: 1460,
  mss_server: 1380, handshake_rtt_ms: 42.4,
}

const issues: Issue[] = [
  {
    id: '1', type: 'tcp_syn_rst', severity: 'critical', title: 'SYN contestado con RST', title_en: 'SYN answered with RST',
    detail: 'El servidor 10.0.0.9 rechaza el puerto 8443.', detail_en: 'Server 10.0.0.9 rejects port 8443.',
    conversation: '10.0.0.5:51001 <-> 10.0.0.9:8443', evidence: { stream_id: 7, dst_port: 8443 },
  },
  {
    id: '2', type: 'tcp_retransmissions', severity: 'warning', title: 'Retransmisiones [evil](http://x) <b>',
    detail: 'Línea uno\nlínea dos', conversation: '10.0.0.5:51000 <-> 203.0.113.10:443',
    evidence: { stream_id: 4, retransmission_pct: 7.5 },
  },
]

const result = {
  file: { name: 'oficina.pcapng', size_bytes: 1000 },
  summary: {
    packets: 1500, bytes: 1, duration_seconds: 75, conversations: 3, start_time_epoch: 1765880000,
    end_time_epoch: 1765880075, avg_packets_per_second: 1, avg_bytes_per_second: 1,
  },
  conversations: { tcp: [conv], udp: [], top_talkers: [] },
  issues,
  network_location: {
    neighbors: [{ protocol: 'lldp', name: 'sw-planta2', port: 'Gi1/0/12', port_description: '', vlan: 20,
      mgmt_ip: '10.0.0.2', platform: '', source_mac: '', packets: 3, first_seen: 0 }],
    gateway: { mac: '00:11:22:33:44:55', ip: '10.0.0.1', packets: 10, share_pct: 90, matches_dhcp: true },
    dhcp_routers: [], dhcp_dns_servers: [],
  },
  capture_quality: { verdict: 'good' },
  meta: { engine_version: '1.7.1', tshark_version: 'TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1).', analysis_duration_ms: 1, truncated_sections: [] },
} as unknown as AnalysisResult

const t = (key: string, params?: Record<string, string | number>) => translate('es', key, params)

test('helpers clean untrusted text', () => {
  assert.equal(oneLine('a\nb\u0007c d'), 'a b c d')
  assert.equal(mdEscape('[x](y) <b>|` a_b'), '\\[x\\](y) \\<b\\>\\|\\` a_b')
  assert.equal(utcStamp(6), null)
  assert.equal(utcStamp(1765880000), '2025-12-16 10:13:20 UTC')
  assert.equal(utcStamp(null), null)
  const labels = new Map<string, string>()
  assert.equal(maskPrivateIps('10.0.0.5 a 8.8.8.8 y 10.0.0.5, 192.168.1.1', labels),
    'interno-1 a 8.8.8.8 y interno-1, interno-2')
})

test('ticket text without symptom leads with the most severe finding', () => {
  const text = buildTicketText(result, { audience: 'ticket', format: 'markdown', lang: 'es', symptom: null, maskInternal: false }, t)
  assert.match(text, /^## Incidencia de red: resultado del análisis/)
  assert.match(text, /### Causa probable\nSYN contestado con RST \(Crítico\)/i)
  assert.match(text, /`10\.0\.0\.5:51001 <-> 10\.0\.0\.9:8443`/)
  // Markdown from the capture is neutralised and kept on one line.
  assert.match(text, /Retransmisiones \\\[evil\\\]\(http:\/\/x\) \\<b\\>/)
  assert.match(text, /^1\. /m)
  assert.match(text, /PcapAnalyzer 1\.7\.1 \(tshark 4\.2\.2\)/)
  assert.ok(!text.includes('stream_id'))
})

test('the symptom reorders the cause', () => {
  const text = buildTicketText(result, { audience: 'ticket', format: 'text', lang: 'es', symptom: 'slow', maskInternal: false }, t)
  assert.match(text, /Síntoma: Va lento/)
  assert.match(text, /CAUSA PROBABLE\nRetransmisiones \[evil\]\(http:\/\/x\) <b> \(/)
  assert.ok(!text.includes('**'))
})

test('provider text carries window, capture point and flow metrics, with internal IPs hidden', () => {
  const text = buildTicketText(result, { audience: 'vendor', format: 'markdown', lang: 'es', symptom: null, maskInternal: true }, t)
  assert.match(text, /\*\*Ventana de la captura:\*\* 2025-12-16 10:13:20 UTC → 2025-12-16 10:14:35 UTC \(1 min 15 s\)/)
  assert.match(text, /switch sw-planta2, puerto Gi1\/0\/12, VLAN 20/)
  assert.match(text, /retransmisiones 7\.5 %, RTT del handshake 42 ms, MSS 1460\/1380/)
  assert.match(text, /203\.0\.113\.10/)
  assert.ok(!/10\.0\.0\.\d/.test(text), text)
  assert.match(text, /Confirmad si algún equipo vuestro filtra/)
})

test('no findings still gives a useful text, in English too', () => {
  const empty = { ...result, issues: [] } as AnalysisResult
  const en = (key: string, params?: Record<string, string | number>) => translate('en', key, params)
  const text = buildTicketText(empty, { audience: 'ticket', format: 'text', lang: 'en', symptom: null, maskInternal: false }, en)
  assert.match(text, /finds no problem/)
  assert.match(text, /Capture again while the failure happens/)
  const vendor = buildTicketText(empty, { audience: 'vendor', format: 'text', lang: 'en', symptom: null, maskInternal: false }, en)
  assert.match(vendor, /nothing to ask the provider/)
})

test('every ask kind has its text', () => {
  assert.equal(askKind('tcp_retransmissions'), 'loss')
  assert.equal(askKind('ike_no_response'), 'vpn')
  assert.equal(askKind('port_scan'), 'other')
  for (const lang of ['es', 'en'] as const) {
    for (const kind of ASK_KINDS) {
      const key = `ticket.askKind.${kind}`
      assert.notEqual(translate(lang, key), key)
    }
  }
})

test('the proof gives filter and frames, and never a filter that would not work', () => {
  const sha256 = 'ab'.repeat(32)
  const proof = { frames: 3, first_frame: 10, last_frame: 42, partial: true, command: '' }
  const withProof = (filter: string) => ({
    ...result, file: { ...result.file, sha256 }, issues: [{ ...issues[1], proof: { ...proof, filter } }],
  }) as AnalysisResult
  const text = (filter: string, maskInternal: boolean) =>
    buildTicketText(withProof(filter), { audience: maskInternal ? 'vendor' : 'ticket', format: 'markdown', lang: 'es', symptom: null, maskInternal }, t)

  const plain = text('tcp.stream == 4 && tcp.analysis.retransmission', true)
  assert.match(plain, /filtro de Wireshark `tcp\.stream == 4 && tcp\.analysis\.retransmission` \(3 tramas, de la 10 a la 42; solo los primeros casos\)/)
  assert.ok(plain.includes(`**SHA-256:** ${sha256}`))
  // Private address: shown in our own ticket, left out (not relabelled) for the provider.
  assert.match(text('ip.addr == 10.0.0.5', false), /`ip\.addr == 10\.0\.0\.5`/)
  const masked = text('ip.addr == 10.0.0.5', true)
  assert.ok(!masked.includes('ip.addr'))
  assert.match(masked, /3 tramas, de la 10 a la 42/)
  assert.ok(!text(`tcp.stream == 1${' || tcp.stream == 2'.repeat(30)}`, false).includes('…'))
})

test('the ticket carries the answers that were given, and only those', () => {
  const options = { audience: 'ticket', format: 'text', lang: 'es', symptom: null, maskInternal: false } as const
  const text = buildTicketText(result, { ...options, context: { who: 'several', when: 'time', time: '10:32', where: null } }, t)
  assert.match(text, /Alcance: A varios/)
  assert.match(text, /Cuándo falló: 10:32 \(hora local\)/)
  assert.doesNotMatch(text, /Dónde se capturó/)
  assert.doesNotMatch(buildTicketText(result, { ...options, context: { who: null, when: 'time', time: '', where: null } }, t), /Cuándo falló/)
})
