// Turns a detected issue into the Wireshark display filter that shows its packets.
// Pure module (no React): `node --test src/issueFilter.test.ts`.
import type { Issue } from './api.ts'

const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)
const str = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null)
const isV6 = (address: string): boolean => address.includes(':')

/** Quote a string literal for a display filter (backslash and double quote escaped). */
export function quoteString(text: string): string {
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

const addr = (address: string): string => `${isV6(address) ? 'ipv6' : 'ip'}.addr == ${address}`

// Wireshark protocol names of the tunnel types the backend reports.
const TUNNEL_PROTOCOLS: Record<string, string> = {
  esp: 'esp', ike: 'isakmp', wireguard: 'wg', openvpn: 'openvpn', gre: 'gre', l2tp: 'l2tp', teredo: 'teredo',
}

const CLEARTEXT_PROTOCOLS: Record<string, string> = {
  FTP: 'ftp', POP3: 'pop', IMAP: 'imap', SMTP: 'smtp', 'HTTP Basic': 'http',
}
const INSECURE_PROTOCOLS: Record<string, string> = {
  Telnet: 'telnet', SMBv1: 'smb', 'SNMP v1': 'snmp', 'SNMP v2c': 'snmp',
}

/** Best display filter for an issue, or null when its evidence does not identify packets. */
export function issueFilter(issue: Issue): string | null {
  const ev = issue.evidence
  const stream = num(ev['stream_id']) ?? num(ev['tcp_stream'])
  if (stream !== null) return `tcp.stream eq ${stream}`

  if (Array.isArray(ev['stream_ids'])) {
    const ids = ev['stream_ids'].map(num).filter((id): id is number => id !== null)
    // tshark 4.x requires commas between set members.
    if (ids.length > 0) return `tcp.stream in {${ids.join(', ')}}`
  }

  const reporter = str(ev['reporter'])
  const icmpType = num(ev['icmp_type'])
  if (issue.type === 'icmp_unreachable' && reporter) {
    const family = isV6(reporter) ? 'ipv6' : 'ip'
    return `${family}.src == ${reporter} && ${isV6(reporter) ? 'icmpv6' : 'icmp'} && _ws.col.info matches "unreachable"`
  }
  if (issue.type === 'icmp_ttl_exceeded' && reporter) {
    const family = isV6(reporter) ? 'ipv6' : 'ip'
    return `${family}.src == ${reporter} && ${isV6(reporter) ? 'icmpv6' : 'icmp'} && _ws.col.info matches "time"`
  }
  if (issue.type.startsWith('icmp_') && icmpType !== null && reporter) {
    return `${isV6(reporter) ? 'ipv6' : 'ip'}.src == ${reporter} && ${isV6(reporter) ? 'icmpv6' : 'icmp'}`
  }

  if (issue.type.startsWith('dns_')) {
    const server = str(ev['server'])
    const name = str(ev['query_name'])
    if (name) return `dns && _ws.col.info contains ${quoteString(name)}`
    if (server) return `dns && ${addr(server)}`
  }

  if (issue.type.startsWith('http_')) {
    const server = str(ev['server'])
    return server ? `http && ${addr(server)}` : 'http'
  }
  if (issue.type.startsWith('dhcp_')) return 'dhcp'
  if (issue.type === 'ipv6_rogue_ra') return 'icmpv6 && _ws.col.info contains "Router Advertisement"'

  if (issue.type === 'df_exceeds_tunnel_mtu') {
    // ip.len and ip.flags.df are not in the in-app filter: frame.len is close enough.
    const proto = TUNNEL_PROTOCOLS[str(ev['tunnel_type']) ?? '']
    const a = str(ev['peer_a'])
    const b = str(ev['peer_b'])
    const mtu = num(ev['path_mtu'])
    if (proto && a && b && mtu !== null) return `${proto} && ${addr(a)} && ${addr(b)} && frame.len > ${mtu}`
    return proto ?? null
  }
  if (issue.type === 'windows_logon_failure' || issue.type === 'windows_auth_misconfig') {
    const server = str(ev['server'])
    const protos = '(kerberos || smb2 || ldap)'
    return server ? `${protos} && ${addr(server)}` : protos
  }
  if (issue.type.startsWith('radius_')) {
    const host = str(ev['server']) ?? str(ev['nas'])
    return host ? `radius && ${addr(host)}` : 'radius'
  }
  // Rows carry no MAC addresses, so 802.1X findings show every EAPOL frame.
  if (issue.type.startsWith('eapol_') || issue.type === 'eap_failure') return 'eapol'
  if (issue.type === 'eap_method_rejected') return ev['seen_on'] === 'radius' ? 'radius' : 'eapol'

  if (issue.type.startsWith('tunnel_')) {
    const proto = TUNNEL_PROTOCOLS[str(ev['tunnel_type']) ?? '']
    if (!proto) return null
    const peers = [ev['sender'] ?? ev['initiator'] ?? ev['peer_a'], ev['silent_peer'] ?? ev['responder'] ?? ev['peer_b']]
      .map(str).filter((p): p is string => Boolean(p))
    return [proto, ...peers.map(addr)].join(' && ')
  }
  if (issue.type === 'port_scan') {
    const scanner = str(ev['scanner'])
    if (!scanner) return null
    const target = str(ev['target'])
    if (ev['kind'] === 'ports' && target) return `tcp && ${addr(scanner).replace('.addr', '.src')} && ${addr(target).replace('.addr', '.dst')}`
    const port = num(ev['port'])
    return port !== null ? `tcp.dstport == ${port} && ${addr(scanner).replace('.addr', '.src')}` : null
  }
  if (issue.type === 'cleartext_credentials') {
    const proto = CLEARTEXT_PROTOCOLS[str(ev['protocol']) ?? '']
    const server = str(ev['server'])
    return proto && server ? `${proto} && ${addr(server)}` : proto ?? null
  }
  if (issue.type === 'insecure_protocol') {
    const proto = INSECURE_PROTOCOLS[str(ev['protocol']) ?? '']
    if (!proto) return null
    const servers = Array.isArray(ev['servers']) ? ev['servers'].map(str).filter(Boolean) as string[] : []
    return servers.length === 1 ? `${proto} && ${addr(servers[0])}` : proto
  }
  if (issue.type === 'arp_spoofing') {
    const mac = str(ev['mac'])
    return mac ? `arp && _ws.col.info contains ${quoteString(mac)}` : 'arp'
  }
  if (issue.type === 'ip_fragment_overlap') {
    const source = str(ev['source'])
    const destination = str(ev['destination'])
    if (source && destination) return `${addr(source)} && ${addr(destination)} && _ws.col.info matches "fragment"`
  }
  if (issue.type === 'ipsec_outer_fragmentation') {
    const a = str(ev['gateway_a'])
    const b = str(ev['gateway_b'])
    if (a && b) return `${addr(a)} && ${addr(b)} && _ws.col.info matches "fragment"`
  }
  if (issue.type === 'ping_loss' || issue.type === 'ping_unanswered' || issue.type === 'snmp_unanswered') {
    const client = str(ev['client'])
    const server = str(ev['server']) ?? (Array.isArray(ev['servers']) && ev['servers'].length === 1 ? str(ev['servers'][0]) : null)
    const proto = issue.type === 'snmp_unanswered' ? 'snmp' : client && isV6(client) ? 'icmpv6' : 'icmp'
    return [proto, ...[client, server].filter((a): a is string => a !== null).map(addr)].join(' && ')
  }
  if (issue.type === 'dhcpv6_no_response') return 'dhcpv6'
  if (issue.type === 'bgp_session_down') {
    const a = str(ev['peer_a'])
    const b = str(ev['peer_b'])
    return a && b ? `bgp && ${addr(a)} && ${addr(b)}` : 'bgp'
  }
  if (issue.type === 'microburst_loss') return 'tcp.analysis.retransmission'
  if (issue.type === 'arp_storm') return 'arp && _ws.col.info contains "Who has"'
  if (issue.type === 'stp_topology_change') return 'stp'
  // The packet list has no MAC column for 802.11 frames: filter by frame kind.
  if (issue.type === 'wifi_retries' || issue.type === 'wifi_weak_signal' || issue.type === 'wifi_low_data_rate') {
    return 'wlan'
  }
  if (issue.type === 'wifi_handshake_failure') return 'eapol'
  if (issue.type === 'wifi_slow_roaming') {
    return 'wlan && _ws.col.info matches "Reassociation|Authentication|Key|EAP"'
  }
  if (issue.type === 'wifi_channel_busy') return 'wlan && _ws.col.info contains "Beacon"'
  if (issue.type === 'wifi_disconnects' || issue.type === 'wifi_deauth_flood') {
    return 'wlan && _ws.col.info matches "Deauthentication|Disassociate"'
  }
  if (issue.type === 'wifi_join_refused') {
    return 'wlan && _ws.col.info matches "Association Response|Authentication"'
  }
  if (issue.type === 'sip_call_failures') return 'sip'
  if (issue.type === 'sip_register_failure') {
    const server = str(ev['registrar'])
    return server ? `sip && ${addr(server)}` : 'sip'
  }
  if (issue.type === 'sip_no_response') {
    const server = str(ev['server'])
    return server ? `sip && ${addr(server)}` : 'sip'
  }
  if (issue.type === 'rtp_one_way') {
    const a = str(ev['src'])
    const b = str(ev['dst'])
    return a && b ? `rtp && ${addr(a)} && ${addr(b)}` : 'rtp'
  }
  if (issue.type === 'rtp_quality') {
    const a = str(ev['src'])
    const b = str(ev['dst'])
    return a && b ? `rtp && ${addr(a)} && ${addr(b)}` : 'rtp'
  }
  if (issue.type === 'ospf_topology_change') return 'ospf'
  if (issue.type === 'fhrp_active_change') {
    const proto = str(ev['protocol'])
    return proto === 'vrrp' || proto === 'hsrp' || proto === 'hsrp2' ? proto : null
  }
  if (issue.type === 'routing_loop') {
    const src = str(ev['src'])
    const dst = str(ev['dst'])
    if (src && dst) return `${addr(src).replace('.addr', '.src')} && ${addr(dst).replace('.addr', '.dst')}`
  }

  const ip = str(ev['ip'])
  if (issue.type === 'ip_duplicate' && ip) return `arp && _ws.col.info contains ${quoteString(ip)}`

  if (issue.type.startsWith('ip_fragment')) return 'ip && _ws.col.info matches "fragment"'
  if (issue.type === 'esp_one_way' || issue.type === 'ike_no_response' || issue.type === 'ike_handshake_incomplete') {
    return issue.type === 'esp_one_way' ? 'esp' : 'isakmp'
  }
  return null
}
