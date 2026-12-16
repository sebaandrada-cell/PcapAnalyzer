import { test } from 'node:test'
import assert from 'node:assert/strict'
import { looksLikeSniffer, parseSniffer, toPcap } from './fortiSniffer.ts'
import { detectKind, parseFirewallOutput } from './firewallOutput.ts'

// Synthetic `diagnose sniffer packet any 'host 10.2.0.8' 6 0 a` output (not from a real device):
// two SYNs with an Ethernet header and a RST seen on a tunnel interface (IP header only).
const SNIFFER = `interfaces=[any]
filters=[host 10.2.0.8]
2026-12-15 10:42:13.123456 port2 in 10.1.1.5.51234 -> 10.2.0.8.445: syn 1000
0x0000	 0009 0f09 0000 0050 5689 1a2b 0800 4500	.......PV..+..E.
0x0010	 0030 0001 4000 4006 25b8 0a01 0105 0a02	.0..@.@.%.......
0x0020	 0008 c822 01bd 0000 03e8 0000 0000 7002	..."..........p.
0x0030	 faf0 a557 0000 0204 05b4 0101 0402	...W..........

2026-12-15 10:42:14.123456 port2 in 10.1.1.5.51234 -> 10.2.0.8.445: syn 1000
0x0000	 0009 0f09 0000 0050 5689 1a2b 0800 4500	.......PV..+..E.
0x0010	 0030 0002 4000 4006 25b7 0a01 0105 0a02	.0..@.@.%.......
0x0020	 0008 c822 01bd 0000 03e8 0000 0000 7002	..."..........p.
0x0030	 faf0 a557 0000 0204 05b4 0101 0402	...W..........

2026-12-15 10:42:14.200000 vpn-sede2 out 10.2.0.8.445 -> 10.1.1.5.51234: rst 0 ack 1001
0x0000	 4500 0030 0003 4000 4006 25b6 0a02 0008	E..0..@.@.%.....
0x0010	 0a01 0105 01bd c822 0000 0000 0000 03e9	......."........
0x0020	 7014 faf0 a544 0000 0204 05b4 0101 0402	p....D..........

3 packets received by filter
0 packets dropped by kernel
`

test('recognises sniffer output', () => {
  assert.equal(looksLikeSniffer(SNIFFER), true)
  assert.equal(detectKind(SNIFFER), 'fortigate_sniffer')
  assert.equal(looksLikeSniffer('0x0000 is not enough'), false)
})

test('reads packets, interfaces and times', () => {
  const parsed = parseSniffer(SNIFFER)
  assert.equal(parsed.packets.length, 3)
  assert.equal(parsed.broken, 0)
  assert.deepEqual(parsed.interfaces, ['port2', 'vpn-sede2'])
  const [a, , c] = parsed.packets
  assert.equal(a.direction, 'in')
  assert.equal(a.absolute, true)
  assert.equal(a.time, Date.UTC(2026, 11, 15, 10, 42, 13) / 1000 + 0.123456)
  assert.equal(a.addedEthernet, false)
  assert.equal(a.bytes.length, 62)
  assert.equal(c.addedEthernet, true)
  assert.deepEqual([...c.bytes.slice(12, 15)], [0x08, 0x00, 0x45])
})

test('writes a valid little-endian pcap', () => {
  const parsed = parseSniffer(SNIFFER)
  const pcap = toPcap(parsed.packets)
  const view = new DataView(pcap.buffer)
  assert.equal(view.getUint32(0, true), 0xa1b2c3d4)
  assert.equal(view.getUint32(20, true), 1) // Ethernet
  assert.equal(view.getUint32(24, true), Date.UTC(2026, 11, 15, 10, 42, 13) / 1000)
  assert.equal(view.getUint32(28, true), 123456)
  assert.equal(view.getUint32(32, true), 62)
  assert.equal(pcap.length, 24 + 3 * (16 + 62))
})

test('relative times start at the given base and gaps break a packet', () => {
  const relative = SNIFFER.replace(/2026-12-15 10:42:13\.123456/, '0.500000').replace(/2026-12-15 10:42:14\.123456/, '1.500000').replace(/2026-12-15 10:42:14\.200000/, '1.600000')
  const parsed = parseSniffer(relative)
  assert.equal(parsed.packets[0].absolute, false)
  const pcap = toPcap(parsed.packets, 1_000_000)
  assert.equal(new DataView(pcap.buffer).getUint32(24, true), 1_000_000)
  const gap = SNIFFER.replace(/\n0x0010[^\n]*/, '')
  assert.equal(parseSniffer(gap).broken, 1)
  assert.equal(parseFirewallOutput(SNIFFER).sniffer?.packets.length, 3)
})
