import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult } from './api.ts'
import { LOG_FINDING_CODES, correlate, csvFields, detectFormat, fortigateFields, logFindings, parseLogs } from './firewallLogs.ts'
import { translate } from './i18n.ts'

// Synthetic lines in the FortiOS 7.x and PAN-OS 10/11 formats (not from real devices).
const FGT = [
  // Implicit deny, twice (SYN retry), nanosecond eventtime.
  'date=2026-12-15 time=10:42:13 devname="FGT-SEDE1" devid="FGT60F0000000000" eventtime=1797327733123456789 tz="+0100" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.1.5 srcport=51234 srcintf="port2" dstip=10.2.0.8 dstport=445 dstintf="port3" sessionid=11 proto=6 action="deny" policyid=0 policytype="policy" service="SMB" sentpkt=0 rcvdpkt=0',
  'date=2026-12-15 time=10:42:14 devname="FGT-SEDE1" devid="FGT60F0000000000" eventtime=1797327734123456789 tz="+0100" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.1.5 srcport=51234 srcintf="port2" dstip=10.2.0.8 dstport=445 dstintf="port3" sessionid=12 proto=6 action="deny" policyid=0 policytype="policy" service="SMB" sentpkt=0 rcvdpkt=0',
  // Allowed with SNAT, nobody answers (timeout, 0 packets back).
  'date=2026-12-15 time=10:43:00 devname="FGT-SEDE1" devid="FGT60F0000000000" tz="+0100" logid="0000000013" type="traffic" subtype="forward" srcip=10.1.1.7 srcport=40000 dstip=203.0.113.50 dstport=443 transip=198.51.100.1 transport=62000 proto=6 action="timeout" policyid=5 sentpkt=3 rcvdpkt=0',
  // Server reset.
  'date=2026-12-15 time=10:44:00 devname="FGT-SEDE1" devid="FGT60F0000000000" tz="+0100" logid="0000000013" type="traffic" subtype="forward" srcip=10.1.1.9 srcport=41000 dstip=10.2.0.20 dstport=8080 proto=6 action="server-rst" policyid=7 sentpkt=2 rcvdpkt=1',
  // Normal accepted session: no finding.
  'date=2026-12-15 time=10:45:00 devname="FGT-SEDE1" devid="FGT60F0000000000" tz="+0100" logid="0000000013" type="traffic" subtype="forward" srcip=10.1.1.9 srcport=41001 dstip=10.2.0.20 dstport=443 proto=6 action="close" policyid=7 sentpkt=10 rcvdpkt=12',
  // IPS block.
  'date=2026-12-15 time=10:46:00 devname="FGT-SEDE1" devid="FGT60F0000000000" tz="+0100" logid="0419016384" type="utm" subtype="ips" srcip=10.1.1.5 srcport=50000 dstip=203.0.113.9 dstport=80 proto=6 action="dropped" attack="Example.Exploit" policyid=5',
  // IPsec phase 1 error.
  'date=2026-12-15 time=10:47:00 devname="FGT-SEDE1" devid="FGT60F0000000000" tz="+0100" logid="0101037124" type="event" subtype="vpn" action="negotiate" remip=198.51.100.200 status="negotiate_error" vpntunnel="vpn-sede2" msg="IPsec phase 1 error"',
  'not a log line',
].join('\n')

// PAN-OS syslog TRAFFIC/THREAT lines: 47 positions are enough for the fields read here.
function panLine(values: Record<number, string>, length = 50): string {
  const fields = Array.from({ length }, (_, i) => values[i] ?? '')
  return fields.map((f) => (f.includes(',') ? `"${f}"` : f)).join(',')
}
const PAN = [
  '<14>Dec 15 10:42:13 PA-VM ' + panLine({
    0: '1', 1: '2026/12/15 10:42:13', 2: '012345678901', 3: 'TRAFFIC', 4: 'drop', 6: '2026/12/15 10:42:13',
    7: '10.1.1.5', 8: '10.2.0.8', 11: 'interzone-default', 14: 'not-applicable', 24: '51234', 25: '445',
    29: 'tcp', 30: 'deny', 45: '0', 46: 'policy-deny',
  }),
  panLine({
    0: '1', 1: '2026/12/15 10:43:00', 3: 'TRAFFIC', 4: 'end', 6: '2026/12/15 10:43:00', 7: '10.1.1.7', 8: '10.2.0.30',
    11: 'allow-web', 14: 'incomplete', 24: '40001', 25: '443', 29: 'tcp', 30: 'allow', 44: '3', 45: '0', 46: 'aged-out',
  }),
  panLine({
    0: '1', 1: '2026/12/15 10:44:00', 3: 'TRAFFIC', 4: 'end', 6: '2026/12/15 10:44:00', 7: '10.1.1.9', 8: '10.2.0.20',
    11: 'allow-app', 14: 'web-browsing', 24: '41000', 25: '8080', 29: 'tcp', 30: 'allow', 45: '1', 46: 'tcp-rst-from-server',
  }),
  panLine({
    0: '1', 1: '2026/12/15 10:46:00', 3: 'THREAT', 4: 'vulnerability', 6: '2026/12/15 10:46:00', 7: '10.1.1.5', 8: '203.0.113.9',
    11: 'allow-web', 24: '50000', 25: '80', 29: 'tcp', 30: 'reset-both', 32: 'Example Exploit(12345)',
  }),
].join('\n')

const PAN_EXPORT = [
  '"Receive Time","Type","Threat/Content Type","Source address","Destination address","NAT Source IP","NAT Destination IP","Rule","Application","Source Port","Destination Port","NAT Source Port","NAT Destination Port","IP Protocol","Action","Packets Received","Session End Reason"',
  '"2026/12/15 10:42:13","TRAFFIC","drop","10.1.1.5","10.2.0.8","","","interzone-default","not-applicable","51234","445","0","0","tcp","deny","0","policy-deny"',
].join('\n')

test('detects FortiGate, Palo Alto syslog and Palo Alto export', () => {
  assert.equal(detectFormat(FGT), 'fortigate')
  assert.equal(detectFormat(PAN), 'paloalto')
  assert.equal(detectFormat(PAN_EXPORT), 'paloalto')
  assert.equal(detectFormat('hello'), null)
})

test('FortiGate key=value fields, quoted values and time zones', () => {
  const f = fortigateFields('a=1 b="two words" c="say \\"hi\\"" d=')
  assert.deepEqual(f, { a: '1', b: 'two words', c: 'say "hi"', d: '' })
  const { entries, skipped } = parseLogs(FGT)
  assert.equal(skipped, 1)
  assert.equal(entries.length, 7)
  assert.equal(entries[0].time, 1797327733.1234567)
  assert.equal(entries[0].zoned, true)
  // date+time+tz when there is no eventtime.
  assert.equal(entries[2].time, Date.parse('2026-12-15T10:43:00+01:00') / 1000)
  assert.equal(entries[2].natSrc, '198.51.100.1')
  assert.equal(entries[2].natSport, 62000)
  assert.equal(entries[0].implicit, true)
  assert.equal(entries[6].kind, 'vpn')
})

test('FortiGate findings: implicit deny merged, no reply, reset, IPS and VPN', () => {
  const findings = logFindings(parseLogs(FGT).entries)
  const byCode = Object.fromEntries(findings.map((f) => [f.code, f]))
  assert.equal(byCode.implicitDeny.count, 2)
  assert.equal(byCode.implicitDeny.dst, '10.2.0.8')
  assert.equal(byCode.implicitDeny.dport, 445)
  assert.deepEqual(byCode.implicitDeny.sources, ['10.1.1.5'])
  assert.equal(byCode.noReply.dst, '203.0.113.50')
  assert.equal(byCode.reset.detail, 'server')
  assert.equal(byCode.threat.detail, 'ips: Example.Exploit')
  assert.equal(byCode.vpnFailure.dst, '198.51.100.200')
  assert.equal(byCode.vpnFailure.detail, 'vpn-sede2')
  assert.equal(findings.length, 5)
  assert.equal(findings[0].severity, 'critical')
})

test('Palo Alto syslog with a syslog prefix: offsets, default rule, aged-out with nothing back, reset, threat', () => {
  const { entries, skipped } = parseLogs(PAN)
  assert.equal(skipped, 0)
  assert.equal(entries.length, 4)
  assert.equal(entries[0].dst, '10.2.0.8')
  assert.equal(entries[0].zoned, false)
  const codes = logFindings(entries).map((f) => [f.code, f.code === 'threat' ? f.detail : f.rule])
  assert.deepEqual(codes.sort(), [
    ['implicitDeny', 'interzone-default'],
    ['noReply', 'allow-web'],
    ['reset', 'allow-app'],
    ['threat', 'vulnerability: Example Exploit(12345)'],
  ].sort())
})

test('Palo Alto CSV export read by header names', () => {
  const { entries } = parseLogs(PAN_EXPORT)
  assert.equal(entries.length, 1)
  assert.equal(entries[0].rule, 'interzone-default')
  assert.equal(entries[0].dport, 445)
  assert.equal(entries[0].natSport, null)
  assert.equal(logFindings(entries)[0].code, 'implicitDeny')
})

test('CSV splitter keeps quoted commas and doubled quotes', () => {
  assert.deepEqual(csvFields('a,"b,c","say ""hi""",'), ['a', 'b,c', 'say "hi"', ''])
})

const result = {
  summary: { start_time_epoch: 1797327700, end_time_epoch: 1797327800 },
  conversations: {
    tcp: [
      { stream_id: 0, src: '10.1.1.5', src_port: 51234, dst: '10.2.0.8', dst_port: 445 },
      // Captured outside the firewall: the source is the NAT address.
      { stream_id: 1, src: '198.51.100.1', src_port: 62000, dst: '203.0.113.50', dst_port: 443 },
      { stream_id: 2, src: '10.9.9.9', src_port: 1, dst: '10.9.9.8', dst_port: 2 },
    ],
    udp: [],
  },
} as unknown as Pick<AnalysisResult, 'conversations' | 'summary'>

test('correlation by 5-tuple, through NAT, with the capture window', () => {
  const { entries } = parseLogs(FGT)
  const correlation = correlate(entries, result)
  assert.deepEqual(correlation.matches.map((m) => [m.streamId, m.viaNat]), [[0, false], [1, true]])
  assert.equal(correlation.matches[0].actions.deny, 2)
  assert.deepEqual(correlation.matches[0].rules, ['0'])
  assert.equal(correlation.matches[1].actions.timeout, 1)
  // Two lines at 10:42:13/14 and one at 10:43:00 fall inside 10:41:40–10:43:20 (±2 min).
  assert.equal(correlation.zoned, 7)
  assert.ok(correlation.inWindow !== null && correlation.inWindow >= 3)
  // Palo Alto times have no zone: no window count.
  assert.equal(correlate(parseLogs(PAN).entries, result).inWindow, null)
})

test('every finding code has texts in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const code of LOG_FINDING_CODES) {
      for (const part of ['title', 'what', 'fix']) {
        const key = `fwLogs.finding.${code}.${part}`
        assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
      }
    }
  }
})
