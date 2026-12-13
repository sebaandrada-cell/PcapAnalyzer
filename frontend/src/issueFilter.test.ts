import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Issue } from './api.ts'
import { compileFilter } from './displayFilter.ts'
import { issueFilter, quoteString } from './issueFilter.ts'

function issue(type: string, evidence: Record<string, unknown>): Issue {
  return { id: type, type, severity: 'warning', title: '', detail: '', conversation: null, evidence }
}

test('TCP issues map to their stream', () => {
  assert.equal(issueFilter(issue('tcp_syn_rst', { stream_id: 3 })), 'tcp.stream eq 3')
  assert.equal(issueFilter(issue('tls_handshake_failure', { tcp_stream: 7 })), 'tcp.stream eq 7')
  assert.equal(issueFilter(issue('tcp_resets', { stream_ids: [1, 4, 9] })), 'tcp.stream in {1, 4, 9}')
})

test('ICMP and DNS issues map to a filter on the reporter or the name', () => {
  assert.equal(
    issueFilter(issue('icmp_unreachable', { reporter: '10.1.0.254', icmp_type: 3, code: 1 })),
    'ip.src == 10.1.0.254 && icmp && _ws.col.info matches "unreachable"',
  )
  assert.match(issueFilter(issue('icmp_ttl_exceeded', { reporter: 'fe80::1', icmp_type: 3 }))!, /^ipv6\.src == fe80::1 && icmpv6/)
  assert.equal(
    issueFilter(issue('dns_unanswered', { query_name: 'a"b.example', server: '8.8.8.8' })),
    'dns && _ws.col.info contains "a\\"b.example"',
  )
  assert.equal(issueFilter(issue('dns_servfail', { server: '8.8.8.8' })), 'dns && ip.addr == 8.8.8.8')
})

test('issues without identifying evidence give null', () => {
  assert.equal(issueFilter(issue('mss_low', {})), null)
})

test('every generated filter compiles with the display-filter engine', () => {
  const samples = [
    issue('tcp_syn_rst', { stream_id: 3 }),
    issue('tcp_resets', { stream_ids: [1, 4] }),
    issue('icmp_unreachable', { reporter: '10.1.0.254', icmp_type: 3 }),
    issue('icmp_ttl_exceeded', { reporter: '2001:db8::1', icmp_type: 3 }),
    issue('dns_unanswered', { query_name: 'x.example', server: '1.1.1.1' }),
    issue('dns_servfail', { server: '2001:db8::53' }),
    issue('ip_duplicate', { ip: '10.0.0.9' }),
    issue('arp_storm', {}),
    issue('ip_fragmentation_high', {}),
    issue('ipsec_outer_fragmentation', { gateway_a: '198.51.100.1', gateway_b: '203.0.113.1' }),
    issue('esp_one_way', {}),
    issue('ike_no_response', {}),
  ]
  for (const sample of samples) {
    const filter = issueFilter(sample)
    assert.ok(filter, sample.type)
    const compiled = compileFilter(filter)
    assert.ok(compiled.ok, `${sample.type}: ${filter}`)
  }
})

test('quoteString escapes quotes and backslashes', () => {
  assert.equal(quoteString('a\\b"c'), '"a\\\\b\\"c"')
})

test('HTTP, DHCP and legacy TLS issues map to filters the local subset can run', () => {
  assert.equal(issueFilter(issue('http_server_errors', { server: '10.0.0.2' })), 'http && ip.addr == 10.0.0.2')
  assert.equal(issueFilter(issue('http_slow', { server: '2001:db8::2' })), 'http && ipv6.addr == 2001:db8::2')
  assert.equal(issueFilter(issue('dhcp_no_response', { clients: ['aa:bb'] })), 'dhcp')
  assert.equal(issueFilter(issue('radius_no_response', { server: '10.2.0.21', server_port: 1812 })), 'radius && ip.addr == 10.2.0.21')
  assert.equal(issueFilter(issue('radius_coa_nak', { nas: '10.2.0.10' })), 'radius && ip.addr == 10.2.0.10')
  assert.equal(issueFilter(issue('eap_method_rejected', { seen_on: 'radius' })), 'radius')
  assert.equal(issueFilter(issue('eap_method_rejected', { seen_on: 'eapol' })), 'eapol')
  assert.equal(issueFilter(issue('eap_failure', { supplicants: ['02:00:00:00:00:33'] })), 'eapol')
  assert.equal(issueFilter(issue('eapol_supplicant_silent', { supplicants: ['02:00:00:00:00:31'] })), 'eapol')
  assert.equal(
    issueFilter(issue('tls_legacy_version', { server: '10.0.0.2', stream_ids: [4, 9] })),
    'tcp.stream in {4, 9}', // tshark 4.x rejects space-separated sets
  )
  for (const filter of ['http && ip.addr == 10.0.0.2', 'dhcp', 'tcp.stream in {4, 9}', 'radius && ip.addr == 10.2.0.21', 'eapol']) {
    assert.ok(compileFilter(filter, new Set(['http', 'dhcp', 'radius', 'eapol'])).ok, filter)
  }
})

test('an ARP storm shows the ARP requests', () => {
  assert.equal(issueFilter(issue('arp_storm', { requests: 150 })), 'arp && _ws.col.info contains "Who has"')
})

test('tunnel issues filter on the tunnel protocol and its peers', () => {
  assert.equal(issueFilter(issue('tunnel_one_way', { tunnel_type: 'gre', sender: '10.0.0.1', silent_peer: '10.0.0.2' })),
    'gre && ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2')
  assert.equal(issueFilter(issue('tunnel_handshake_no_response', { tunnel_type: 'wireguard', initiator: '10.0.0.1', responder: '10.0.0.2' })),
    'wg && ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2')
  assert.equal(issueFilter(issue('tunnel_renegotiation', { tunnel_type: 'ike', peer_a: '10.0.0.1', peer_b: '10.0.0.2' })),
    'isakmp && ip.addr == 10.0.0.1 && ip.addr == 10.0.0.2')
  assert.equal(issueFilter(issue('tunnel_renegotiation', { tunnel_type: 'unknown' })), null)
  for (const type of ['tunnel_one_way', 'tunnel_handshake_no_response']) {
    const filter = issueFilter(issue(type, { tunnel_type: 'openvpn', sender: '10.0.0.1', silent_peer: '10.0.0.2', initiator: '10.0.0.1', responder: '10.0.0.2' }))
    assert.ok(filter && compileFilter(filter).ok, `${type}: ${filter}`)
  }
})

test('security issues map to filters the local subset can run', () => {
  const cases: Array<[Issue, string]> = [
    [issue('port_scan', { scanner: '10.0.0.66', kind: 'ports', target: '10.0.0.10' }),
      'tcp && ip.src == 10.0.0.66 && ip.dst == 10.0.0.10'],
    [issue('port_scan', { scanner: '10.0.0.66', kind: 'hosts', port: 445 }),
      'tcp.dstport == 445 && ip.src == 10.0.0.66'],
    [issue('cleartext_credentials', { protocol: 'FTP', server: '10.0.0.21' }), 'ftp && ip.addr == 10.0.0.21'],
    [issue('cleartext_credentials', { protocol: 'HTTP Basic', server: '10.0.0.80' }), 'http && ip.addr == 10.0.0.80'],
    [issue('insecure_protocol', { protocol: 'SMBv1', servers: ['10.0.0.45'] }), 'smb && ip.addr == 10.0.0.45'],
    [issue('insecure_protocol', { protocol: 'SNMP v2c', servers: ['10.0.0.1', '10.0.0.2'] }), 'snmp'],
    [issue('arp_spoofing', { mac: '02:00:00:00:00:66' }), 'arp && _ws.col.info contains "02:00:00:00:00:66"'],
    [issue('ip_fragment_overlap', { source: '10.1.1.1', destination: '10.0.0.2' }),
      'ip.addr == 10.1.1.1 && ip.addr == 10.0.0.2 && _ws.col.info matches "fragment"'],
  ]
  for (const [sample, expected] of cases) {
    const filter = issueFilter(sample)
    assert.equal(filter, expected, sample.type)
    assert.ok(compileFilter(filter!).ok, `${sample.type}: ${filter}`)
  }
})

test('IPsec fragmentation points at the fragments between the two gateways', () => {
  const filter = issueFilter(issue('ipsec_outer_fragmentation', { gateway_a: '198.51.100.1', gateway_b: '203.0.113.1' }))
  assert.equal(filter, 'ip.addr == 198.51.100.1 && ip.addr == 203.0.113.1 && _ws.col.info matches "fragment"')
})

test('tunnel MTU issues point at the tunnel, its oversized packets or its SYNs', () => {
  const cases: [Issue, string][] = [
    [issue('tunnel_mtu_inferred', { tunnel_type: 'esp', peer_a: '198.51.100.1', peer_b: '203.0.113.1', tunnel_mtu: 1419 }),
      'esp && ip.addr == 198.51.100.1 && ip.addr == 203.0.113.1'],
    [issue('df_exceeds_tunnel_mtu', { tunnel_type: 'esp', peer_a: '198.51.100.1', peer_b: '203.0.113.1', path_mtu: 1492 }),
      'esp && ip.addr == 198.51.100.1 && ip.addr == 203.0.113.1 && frame.len > 1492'],
    [issue('mss_not_clamped', { tunnel_type: 'gre', peer_a: '198.51.100.1', peer_b: '203.0.113.1', stream_ids: [0, 3] }),
      'tcp.stream in {0, 3}'],
  ]
  for (const [sample, expected] of cases) {
    const filter = issueFilter(sample)
    assert.equal(filter, expected, sample.type)
    assert.ok(compileFilter(filter!).ok, `${sample.type}: ${filter}`)
  }
})

test('rogue DHCP and IPv6 router findings map to filters the local subset can run', () => {
  assert.equal(issueFilter(issue('dhcp_rogue_server', { servers: [] })), 'dhcp')
  const ra = issueFilter(issue('ipv6_rogue_ra', { routers: [] }))
  assert.equal(ra, 'icmpv6 && _ws.col.info contains "Router Advertisement"')
  assert.ok(compileFilter(ra!).ok, ra!)
  assert.equal(issueFilter(issue('tcp_syn_unanswered', { stream_ids: [2, 5] })), 'tcp.stream in {2, 5}')
  assert.equal(issueFilter(issue('tcp_synack_rst', { stream_ids: [7] })), 'tcp.stream in {7}')
})

test('Windows logon findings map to Kerberos, SMB2 and LDAP on the server', () => {
  const f = issueFilter(issue('windows_logon_failure', { server: '10.0.0.10' }))
  assert.ok(f && f.includes('kerberos') && f.includes('10.0.0.10'), f ?? '')
  assert.ok(compileFilter(f!).ok, f!)
  const g = issueFilter(issue('windows_auth_misconfig', {}))
  assert.equal(g, '(kerberos || smb2 || ldap)')
  assert.ok(compileFilter(g!).ok, g!)
})

test('network instability findings filter on their protocol or flow', () => {
  assert.equal(issueFilter(issue('stp_topology_change', { episodes: 2 })), 'stp')
  assert.equal(issueFilter(issue('ospf_topology_change', { routers: [] })), 'ospf')
  assert.equal(issueFilter(issue('fhrp_active_change', { protocol: 'vrrp' })), 'vrrp')
  assert.equal(issueFilter(issue('fhrp_active_change', { protocol: 'other' })), null)
  assert.equal(issueFilter(issue('routing_loop', { src: '10.9.9.9', dst: '172.16.5.5' })),
    'ip.src == 10.9.9.9 && ip.dst == 172.16.5.5')
})

test('VoIP issues map to SIP and RTP filters that compile', () => {
  const cases: Array<[string, Record<string, unknown>, string]> = [
    ['sip_call_failures', {}, 'sip'],
    ['sip_register_failure', { registrar: '203.0.113.10' }, 'sip && ip.addr == 203.0.113.10'],
    ['sip_no_response', { server: '203.0.113.10' }, 'sip && ip.addr == 203.0.113.10'],
    ['rtp_one_way', { src: '192.168.1.50', dst: '203.0.113.10' }, 'rtp && ip.addr == 192.168.1.50 && ip.addr == 203.0.113.10'],
    ['rtp_quality', { src: '192.168.1.50', dst: '203.0.113.10' }, 'rtp && ip.addr == 192.168.1.50 && ip.addr == 203.0.113.10'],
  ]
  for (const [type, evidence, expected] of cases) {
    const filter = issueFilter(issue(type, evidence))
    assert.equal(filter, expected)
    assert.ok(compileFilter(filter!, new Set(['sip', 'rtp'])).ok, filter!)
  }
  assert.equal(issueFilter(issue('rtp_quality', {})), 'rtp')
})

test('Wi-Fi issues filter by 802.11 frame kind', () => {
  const cases: Array<[string, string]> = [
    ['wifi_retries', 'wlan'],
    ['wifi_weak_signal', 'wlan'],
    ['wifi_disconnects', 'wlan && _ws.col.info matches "Deauthentication|Disassociate"'],
    ['wifi_deauth_flood', 'wlan && _ws.col.info matches "Deauthentication|Disassociate"'],
    ['wifi_join_refused', 'wlan && _ws.col.info matches "Association Response|Authentication"'],
    ['wifi_low_data_rate', 'wlan'],
    ['wifi_handshake_failure', 'eapol'],
    ['wifi_slow_roaming', 'wlan && _ws.col.info matches "Reassociation|Authentication|Key|EAP"'],
    ['wifi_channel_busy', 'wlan && _ws.col.info contains "Beacon"'],
  ]
  for (const [type, expected] of cases) {
    const filter = issueFilter(issue(type, { sender: '02:00:00:00:00:c2' }))
    assert.equal(filter, expected)
    assert.ok(compileFilter(filter!, new Set(['wlan', 'eapol'])).ok, `${type}: ${filter}`)
  }
})
