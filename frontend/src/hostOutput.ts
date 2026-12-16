// Command output from the technician's own machine or a server, explained:
// Windows `ipconfig /all`, `route print`, `netsh wlan show interfaces`, Linux
// `ip a` / `ip r`, `traceroute` / `tracert`, `nslookup` and `dig`. English and
// Spanish Windows labels are both read. Runs in the browser.
// Pure module: `node --test src/hostOutput.test.ts`.
import type { Finding } from './firewallOutput.ts'

export type HostKind = 'win_ipconfig' | 'win_route' | 'win_wlan' | 'linux_ip' | 'traceroute' | 'nslookup' | 'dig'

/** Signal (%) below which Wi-Fi is weak, and below which it is bad. */
export const WLAN_SIGNAL_WEAK = 50
export const WLAN_SIGNAL_BAD = 30
/** Link rate (Mbps) below which Wi-Fi is slow. */
export const WLAN_RATE_LOW = 24
/** Added delay (ms) at one hop, kept by the following hops, that counts as a jump. */
export const TRACE_JUMP_MS = 80
/** DNS answer time (ms) above which dig output is slow. */
export const DNS_SLOW_MS = 500

const clip = (line: string): string => {
  const trimmed = line.trim()
  return trimmed.length > 300 ? `${trimmed.slice(0, 299)}…` : trimmed
}

const norm = (label: string): string =>
  label.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()

const IPV4 = /\b((?:\d{1,3}\.){3}\d{1,3})\b/

function ipValue(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null
  return parts.reduce((acc, p) => acc * 256 + Number(p), 0)
}

export function isPrivateIp(ip: string): boolean {
  const v = ipValue(ip)
  if (v === null) return true
  const inRange = (base: string, bits: number) => {
    const b = ipValue(base) as number
    const size = 2 ** (32 - bits)
    return v >= b && v < b + size
  }
  return inRange('10.0.0.0', 8) || inRange('172.16.0.0', 12) || inRange('192.168.0.0', 16)
    || inRange('100.64.0.0', 10) || inRange('169.254.0.0', 16) || inRange('127.0.0.0', 8)
}

// ---------------------------------------------------------------- detection

export function detectHostKinds(text: string): HostKind[] {
  const kinds: HostKind[] = []
  if (/Windows IP Configuration|Configuraci[oó]n IP de Windows/i.test(text)) kinds.push('win_ipconfig')
  if (/IPv4 Route Table|Tabla de rutas IPv4/i.test(text)) kinds.push('win_route')
  if (/^\s*(Radio type|Tipo de radio)\s*:/im.test(text) && /^\s*(Signal|Se[nñ]al)\s*:/im.test(text)) kinds.push('win_wlan')
  if (/^\d+: [\w@.-]+: <[^>]*> mtu \d+/m.test(text) || /^default via \S+/m.test(text)) kinds.push('linux_ip')
  if (/^traceroute to /m.test(text) || /Tracing route to|Traza a la direcci[oó]n|Traza a /i.test(text)) kinds.push('traceroute')
  if (/^; <<>> DiG /m.test(text)) kinds.push('dig')
  else if (/^(Server|Servidor|Default Server|Servidor predeterminado):\s/m.test(text)) kinds.push('nslookup')
  return kinds
}

export function parseHostOutput(text: string, kinds: HostKind[]): Finding[] {
  const out: Finding[] = []
  for (const kind of kinds) {
    switch (kind) {
      case 'win_ipconfig': out.push(...ipconfig(text)); break
      case 'win_route': out.push(...routePrint(text)); break
      case 'win_wlan': out.push(...wlan(text)); break
      case 'linux_ip': out.push(...linuxIp(text)); break
      case 'traceroute': out.push(...traceroute(text)); break
      case 'nslookup': out.push(...nslookup(text)); break
      case 'dig': out.push(...dig(text)); break
    }
  }
  return out
}

// ---------------------------------------------------------------- ipconfig /all

interface Adapter {
  name: string
  header: string
  fields: Map<string, string[]>
}

const IPCONFIG_LABEL: Record<string, string> = {
  'default gateway': 'gateway', 'puerta de enlace predeterminada': 'gateway',
  'dns servers': 'dns', 'servidores dns': 'dns',
  'ipv4 address': 'ipv4', 'direccion ipv4': 'ipv4', 'ip address': 'ipv4', 'direccion ip': 'ipv4',
  'autoconfiguration ipv4 address': 'apipa', 'direccion ipv4 de configuracion automatica': 'apipa',
  'dhcp enabled': 'dhcp', 'dhcp habilitado': 'dhcp',
  'primary dns suffix': 'suffix', 'sufijo dns principal': 'suffix',
  'connection specific dns suffix': 'connSuffix', 'sufijo dns especifico para la conexion': 'connSuffix',
  'media state': 'media', 'estado de los medios': 'media',
}

function adapters(text: string): { global: Map<string, string[]>; list: Adapter[] } {
  const global = new Map<string, string[]>()
  const list: Adapter[] = []
  let current: Map<string, string[]> = global
  let lastKey: string | null = null
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    if (/^\S.*:\s*$/.test(line) && !/configuration|configuraci/i.test(line)) {
      const adapter: Adapter = { name: line.trim().replace(/:\s*$/, '').slice(0, 120), header: line, fields: new Map() }
      list.push(adapter)
      current = adapter.fields
      lastKey = null
      continue
    }
    const m = line.match(/^\s+([^:]+?)[\s.]*:\s*(.*)$/)
    if (m && /[a-z]/i.test(m[1]) && !/^\s{20,}/.test(line)) {
      const key = IPCONFIG_LABEL[norm(m[1])] ?? null
      lastKey = key
      if (key) current.set(key, [...(current.get(key) ?? []), m[2].trim()])
      continue
    }
    // Continuation line (second DNS server, IPv4 gateway after an IPv6 one).
    if (lastKey && /^\s{20,}\S/.test(line)) current.get(lastKey)?.push(line.trim())
  }
  return { global, list }
}

const ipv4Of = (values: string[] | undefined): string[] =>
  (values ?? []).map((v) => v.match(IPV4)?.[1] ?? null).filter((v): v is string => v !== null && v !== '0.0.0.0')

function ipconfig(text: string): Finding[] {
  const out: Finding[] = []
  const { global, list } = adapters(text)
  const withGateway = list.filter((a) => ipv4Of(a.fields.get('gateway')).length > 0)
  for (const adapter of list) {
    const apipa = [...ipv4Of(adapter.fields.get('apipa')), ...ipv4Of(adapter.fields.get('ipv4')).filter((ip) => ip.startsWith('169.254.'))]
    if (apipa.length) {
      out.push({ code: 'hostApipa', severity: 'critical', params: { adapter: adapter.name, ip: apipa[0] }, line: clip(adapter.header) })
    }
  }
  const gateways = new Set(withGateway.flatMap((a) => ipv4Of(a.fields.get('gateway'))))
  if (withGateway.length > 1 && gateways.size > 1) {
    out.push({
      code: 'hostMultiGateway', severity: 'warning',
      params: { list: withGateway.map((a) => `${a.name} (${ipv4Of(a.fields.get('gateway')).join(', ')})`).join('; ') },
      line: clip(withGateway[1].header),
    })
  }
  const suffix = (global.get('suffix') ?? []).find((v) => v.trim() !== '')
  const domainSuffix = suffix ?? list.flatMap((a) => a.fields.get('connSuffix') ?? []).find((v) => /\.\w+/.test(v) && !/^(home|lan|local|localdomain|fritz\.box)$/i.test(v))
  if (domainSuffix) {
    for (const adapter of withGateway) {
      const publicDns = ipv4Of(adapter.fields.get('dns')).filter((ip) => !isPrivateIp(ip))
      if (publicDns.length) {
        out.push({
          code: 'hostPublicDnsDomain', severity: 'warning',
          params: { adapter: adapter.name, dns: publicDns.join(', '), domain: domainSuffix.slice(0, 100) },
          line: clip(adapter.header),
        })
      }
    }
  }
  return out
}

// ---------------------------------------------------------------- route print

function routePrint(text: string): Finding[] {
  const defaults: { gateway: string; iface: string; metric: number; line: string }[] = []
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)\s+(\d+)\s*$/)
    if (m && ipValue(m[1]) !== null) defaults.push({ gateway: m[1], iface: m[2], metric: Number(m[3]), line })
  }
  const gateways = new Set(defaults.map((d) => d.gateway))
  if (defaults.length > 1 && gateways.size > 1) {
    const sorted = [...defaults].sort((a, b) => a.metric - b.metric)
    return [{
      code: 'hostMultiDefaultRoute', severity: 'warning',
      params: { list: sorted.map((d) => `${d.gateway} (${d.iface}, ${d.metric})`).join('; '), best: sorted[0].gateway },
      line: clip(sorted[1].line),
    }]
  }
  if (defaults.length === 0 && !/^\s*0\.0\.0\.0\s+0\.0\.0\.0/m.test(text) && /Active Routes|Rutas activas/i.test(text)) {
    return [{ code: 'hostNoDefaultRoute', severity: 'warning', params: {}, line: clip(text.split(/\r?\n/).find((l) => /Route Table|Tabla de rutas/i.test(l)) ?? '') }]
  }
  return []
}

// ---------------------------------------------------------------- netsh wlan show interfaces

const WLAN_LABEL: Record<string, string> = {
  'signal': 'signal', 'senal': 'signal',
  'radio type': 'radio', 'tipo de radio': 'radio',
  'receive rate mbps': 'rx', 'velocidad de recepcion mbps': 'rx',
  'transmit rate mbps': 'tx', 'velocidad de transmision mbps': 'tx',
  'channel': 'channel', 'canal': 'channel',
  'ssid': 'ssid', 'bssid': 'bssid', 'ap bssid': 'bssid',
  'state': 'state', 'estado': 'state',
}

function wlan(text: string): Finding[] {
  const out: Finding[] = []
  const blocks = text.split(/\r?\n(?=\s*(?:Name|Nombre)\s*:)/)
  for (const block of blocks) {
    const fields = new Map<string, { value: string; line: string }>()
    for (const line of block.split(/\r?\n/)) {
      const m = line.match(/^\s*([^:]+?)\s*:\s*(.+)$/)
      if (!m) continue
      const key = WLAN_LABEL[norm(m[1])]
      if (key && !fields.has(key)) fields.set(key, { value: m[2].trim(), line })
    }
    const signal = fields.get('signal')
    if (!signal) continue
    const pct = Number(signal.value.replace(/[^\d]/g, ''))
    const ssid = fields.get('ssid')?.value.slice(0, 64) ?? '?'
    const channel = fields.get('channel')?.value ?? '?'
    const band = /^\d+$/.test(channel) ? (Number(channel) <= 14 ? '2.4 GHz' : '5/6 GHz') : '?'
    if (pct < WLAN_SIGNAL_WEAK) {
      out.push({ code: 'hostWifiWeak', severity: pct < WLAN_SIGNAL_BAD ? 'critical' : 'warning', params: { signal: pct, ssid, channel, band }, line: clip(signal.line) })
    }
    const rates = ['rx', 'tx'].map((k) => fields.get(k)).filter((v): v is { value: string; line: string } => v !== undefined)
    const slow = rates.find((r) => Number(r.value.replace(',', '.')) > 0 && Number(r.value.replace(',', '.')) < WLAN_RATE_LOW)
    if (slow) out.push({ code: 'hostWifiSlow', severity: 'warning', params: { rate: slow.value, ssid, band }, line: clip(slow.line) })
    const radio = fields.get('radio')
    if (radio && /802\.11[bg]\s*$/i.test(radio.value)) {
      out.push({ code: 'hostWifiLegacy', severity: 'info', params: { radio: radio.value }, line: clip(radio.line) })
    }
  }
  return out
}

// ---------------------------------------------------------------- Linux ip a / ip r

function linuxIp(text: string): Finding[] {
  const out: Finding[] = []
  let iface: { name: string; mtu: number; line: string } | null = null
  for (const line of text.split(/\r?\n/)) {
    const head = line.match(/^\d+: ([\w@.-]+): <([^>]*)> mtu (\d+)/)
    if (head) {
      iface = { name: head[1].split('@')[0], mtu: Number(head[3]), line }
      const virtual = /^(lo|tun|tap|wg|ppp|docker|veth|br-|virbr|vxlan|gre|ipsec|zt)/.test(iface.name)
      if (!virtual && iface.mtu < 1500 && head[2].includes('UP')) {
        out.push({ code: 'hostLowMtu', severity: 'info', params: { iface: iface.name, mtu: iface.mtu }, line: clip(line) })
      }
      continue
    }
    const inet = line.match(/^\s+inet (169\.254\.\d+\.\d+)/)
    if (inet && iface) out.push({ code: 'hostApipa', severity: 'critical', params: { adapter: iface.name, ip: inet[1] }, line: clip(line) })
  }
  const defaults = [...text.matchAll(/^default via (\S+) dev (\S+)(?:.*?metric (\d+))?.*$/gm)]
  const gateways = new Set(defaults.map((m) => m[1]))
  if (defaults.length > 1 && gateways.size > 1) {
    const metrics = new Set(defaults.map((m) => m[3] ?? '0'))
    out.push({
      code: 'hostMultiDefaultRoute', severity: metrics.size < defaults.length ? 'warning' : 'info',
      params: { list: defaults.map((m) => `${m[1]} (${m[2]}, ${m[3] ?? '0'})`).join('; '), best: defaults[0][1] },
      line: clip(defaults[1][0]),
    })
  }
  return out
}

// ---------------------------------------------------------------- traceroute / tracert

interface Hop {
  n: number
  ip: string | null
  rtts: number[]
  line: string
}

export function parseHops(text: string): { target: string | null; hops: Hop[] } {
  const headLine = text.split(/\r?\n/).find((l) => /traceroute to|Tracing route to|Traza a/i.test(l)) ?? ''
  const target = headLine.match(/[[(]((?:\d{1,3}\.){3}\d{1,3})[\])]/)?.[1] ?? headLine.match(IPV4)?.[1] ?? null
  const hops: Hop[] = []
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s{0,3}(\d{1,2})\s+(.*)$/)
    if (!m) continue
    const body = m[2]
    if (/hops max|saltos|Tracing|Traza/i.test(body)) continue
    const rtts = [...body.matchAll(/(<?\s*\d+(?:[.,]\d+)?)\s*ms/g)].map((r) => (r[1].includes('<') ? 0.5 : Number(r[1].replace(',', '.'))))
    const ips = [...body.matchAll(/\[?\(?((?:\d{1,3}\.){3}\d{1,3})\)?\]?/g)].map((r) => r[1])
    hops.push({ n: Number(m[1]), ip: ips.length ? ips[ips.length - 1] : null, rtts, line })
  }
  return { target, hops }
}

const avg = (values: number[]): number => values.reduce((a, b) => a + b, 0) / values.length

function traceroute(text: string): Finding[] {
  const out: Finding[] = []
  const { target, hops } = parseHops(text)
  if (!hops.length) return out
  const answered = hops.filter((h) => h.ip !== null && h.rtts.length > 0)
  const last = answered[answered.length - 1]
  const reached = target !== null && answered.some((h) => h.ip === target)
  const trailingSilent = hops.length - 1 - hops.indexOf(last ?? hops[0])
  if (!reached && trailingSilent >= 2) {
    out.push({
      code: 'hostTraceStops', severity: 'warning',
      params: { hop: last?.n ?? 0, ip: last?.ip ?? '?', target: target ?? '?' },
      line: clip((last ?? hops[0]).line),
    })
  }
  for (let i = 1; i < answered.length; i++) {
    const before = avg(answered[i - 1].rtts)
    const here = avg(answered[i].rtts)
    const after = answered.slice(i + 1)
    const kept = after.length === 0 || after.every((h) => avg(h.rtts) >= before + (here - before) * 0.6)
    if (here - before >= TRACE_JUMP_MS && kept) {
      out.push({
        code: 'hostTraceJump', severity: 'warning',
        params: { hop: answered[i].n, ip: answered[i].ip ?? '?', from: Math.round(before), to: Math.round(here), prev: answered[i - 1].ip ?? '?' },
        line: clip(answered[i].line),
      })
      break
    }
  }
  return out
}

// ---------------------------------------------------------------- nslookup / dig

function nslookup(text: string): Finding[] {
  const out: Finding[] = []
  const lines = text.split(/\r?\n/)
  const serverLine = lines.findIndex((l) => /^(Server|Servidor|Default Server|Servidor predeterminado):/.test(l))
  const address = lines.slice(serverLine + 1, serverLine + 3).join(' ').match(IPV4)?.[1] ?? null
  const find = (re: RegExp) => lines.find((l) => re.test(l))
  const timeout = find(/timed out|tiempo de espera|no response from server|no servers could be reached/i)
  const nx = find(/Non-existent domain|NXDOMAIN|Nombre no existente|can't find .*: NXDOMAIN|no existe/i)
  const servfail = find(/SERVFAIL|Server failed|Error del servidor|Server failure/i)
  const refused = find(/REFUSED|Query refused|Consulta rechazada/i)
  const server = address ?? '?'
  if (timeout) out.push({ code: 'hostDnsTimeout', severity: 'critical', params: { server }, line: clip(timeout) })
  else if (servfail) out.push({ code: 'hostDnsServfail', severity: 'warning', params: { server }, line: clip(servfail) })
  else if (refused) out.push({ code: 'hostDnsRefused', severity: 'warning', params: { server }, line: clip(refused) })
  else if (nx) out.push({ code: 'hostDnsNx', severity: 'warning', params: { server }, line: clip(nx) })
  if (address && !isPrivateIp(address) && /^(Server|Servidor)/.test(lines[serverLine] ?? '')) {
    out.push({ code: 'hostDnsPublic', severity: 'info', params: { server: address }, line: clip(lines[serverLine + 1] ?? lines[serverLine]) })
  }
  return out
}

function dig(text: string): Finding[] {
  const out: Finding[] = []
  const status = text.match(/status: (\w+)/)
  const server = text.match(/^;; SERVER: ([^#\s(]+)/m)?.[1] ?? '?'
  const time = text.match(/^;; Query time: (\d+) msec/m)
  const timeout = text.match(/^;; .*(connection timed out|no servers could be reached|communications error).*$/m)
  if (timeout) {
    out.push({ code: 'hostDnsTimeout', severity: 'critical', params: { server }, line: clip(timeout[0]) })
    return out
  }
  const statusLine = status ? clip(text.split(/\r?\n/).find((l) => l.includes(status[0])) ?? status[0]) : ''
  if (status?.[1] === 'NXDOMAIN') out.push({ code: 'hostDnsNx', severity: 'warning', params: { server }, line: statusLine })
  if (status?.[1] === 'SERVFAIL') out.push({ code: 'hostDnsServfail', severity: 'warning', params: { server }, line: statusLine })
  if (status?.[1] === 'REFUSED') out.push({ code: 'hostDnsRefused', severity: 'warning', params: { server }, line: statusLine })
  if (status?.[1] === 'NOERROR' && /ANSWER: 0,/.test(text)) {
    out.push({ code: 'hostDnsNoData', severity: 'info', params: { server }, line: clip(text.match(/^;; flags:.*$/m)?.[0] ?? statusLine) })
  }
  if (time && Number(time[1]) > DNS_SLOW_MS) {
    out.push({ code: 'hostDnsSlow', severity: 'warning', params: { server, ms: Number(time[1]) }, line: clip(time[0]) })
  }
  return out
}

export const HOST_FINDING_CODES = [
  'hostApipa', 'hostMultiGateway', 'hostPublicDnsDomain', 'hostMultiDefaultRoute', 'hostNoDefaultRoute',
  'hostWifiWeak', 'hostWifiSlow', 'hostWifiLegacy', 'hostLowMtu', 'hostTraceStops', 'hostTraceJump',
  'hostDnsTimeout', 'hostDnsServfail', 'hostDnsRefused', 'hostDnsNx', 'hostDnsNoData', 'hostDnsSlow', 'hostDnsPublic',
] as const
