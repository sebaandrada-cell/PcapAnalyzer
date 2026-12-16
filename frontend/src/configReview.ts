// Firewall configuration review in the browser: FortiGate (`show full-configuration`
// or a backup .conf) and Palo Alto (running-config XML). Two kinds of checks:
// hygiene (any-any rules, rules without log, shadowed rules, admin access on the
// internet side, unused objects...) and checks tied to the analysed capture
// (MSS clamping when the capture shows an MSS problem, SIP ALG when calls fail,
// which rule a blocked SYN hits, and the IPsec settings of both ends when two
// configs are loaded). Secrets are masked while reading and never kept; the
// config never leaves the page. Pure module: `node --test src/configReview.test.ts`.
import type { Issue } from './api.ts'
import { cleanHost, cleanPort } from './firewallOutput.ts'

export type ConfigVendor = 'fortios' | 'panos'
export type ConfigSeverity = 'critical' | 'warning' | 'info'

export const MAX_CONFIG_CHARS = 20_000_000
/** Session TTL (seconds) above which the review flags it. FortiOS and PAN-OS default to 3600. */
export const SESSION_TTL_HIGH = 86_400
const MAX_LIST = 10

// ---------------------------------------------------------------- normalized model

export interface AddressRange {
  /** IPv4 range as 32-bit unsigned integers; null for objects this review cannot resolve (FQDN, IPv6, geo...). */
  lo: number
  hi: number
}

export interface PortRange {
  proto: number // 6, 17, or 0 = any protocol
  lo: number
  hi: number
}

export interface Rule {
  /** Policy ID (FortiOS) or rule name (PAN-OS): how the technician finds it. */
  id: string
  name: string | null
  position: number
  enabled: boolean
  from: string[]
  to: string[]
  src: string[]
  dst: string[]
  service: string[]
  app: string[]
  action: 'allow' | 'deny'
  log: boolean
  mss: boolean
}

export interface Interface {
  name: string
  /** IPv4 address in dotted form, when the interface has one. */
  ip: string | null
  zone: string | null
  wan: boolean
  /** Admin protocols allowed on the interface (lower case: https, ssh, http, telnet, snmp, ping...). */
  access: string[]
  mss: boolean
  tunnel: boolean
}

export interface Proposal {
  enc: string
  /** Integrity/PRF algorithm; null for AEAD ciphers in phase 2. */
  hash: string | null
}

export interface Tunnel {
  name: string
  remoteGw: string | null
  localGw: string | null
  ikeVersion: 1 | 2 | null
  p1: Proposal[]
  p1Dh: number[]
  p1Life: number | null
  /** Dead peer detection on/off, or null when the config does not say. */
  dpd: boolean | null
  p2: Proposal[]
  /** DH groups for PFS; empty when PFS is off. */
  pfs: number[]
  p2Life: number | null
  local: string[]
  remote: string[]
}

export interface ConfigModel {
  vendor: ConfigVendor
  hostname: string | null
  version: string | null
  /** How many secret values (keys, password hashes, SNMP communities...) were masked while reading. */
  masked: number
  interfaces: Interface[]
  addresses: Map<string, AddressRange[] | null>
  addressGroups: Map<string, string[]>
  services: Map<string, PortRange[]>
  serviceGroups: Map<string, string[]>
  rules: Rule[]
  tunnels: Tunnel[]
  sessionTtl: number | null
  asymroute: boolean
  /** True/false when the config says; null when it cannot be told. */
  sipAlg: boolean | null
  sipAlgDetail: string | null
  /** Admin accounts with no trusted-host restriction (FortiOS), or a management interface with no permitted IPs (PAN-OS). */
  openAdmins: string[]
  /** Names of address objects that nothing references. */
  unusedAddresses: string[]
  insecureMgmt: string[]
}

// ---------------------------------------------------------------- helpers

const SECRET_KEY = /pass|psk|secret|private-?key|pre-shared-key|community|token|phash|^key$|auth-pwd/i

export function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null
    value = value * 256 + Number(part)
  }
  return value
}

const intToIp = (value: number): string =>
  [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.')

function maskBits(mask: string): number | null {
  if (/^\d{1,2}$/.test(mask)) return Number(mask) <= 32 ? Number(mask) : null
  const value = ipToInt(mask)
  if (value === null) return null
  const bits = value.toString(2).padStart(32, '0')
  return /^1*0*$/.test(bits) ? bits.indexOf('0') === -1 ? 32 : bits.indexOf('0') : null
}

function cidrRange(ip: string, bits: number): AddressRange | null {
  const base = ipToInt(ip)
  if (base === null || bits < 0 || bits > 32) return null
  const size = 2 ** (32 - bits)
  const lo = Math.floor(base / size) * size
  return { lo, hi: lo + size - 1 }
}

/** "10.0.0.0/24", "10.0.0.0 255.255.255.0", "10.0.0.1-10.0.0.9" or a single address into a range. */
export function parseRange(text: string): AddressRange | null {
  const value = text.trim()
  const dash = value.match(/^([\d.]+)\s*-\s*([\d.]+)$/)
  if (dash) {
    const lo = ipToInt(dash[1])
    const hi = ipToInt(dash[2])
    return lo !== null && hi !== null && lo <= hi ? { lo, hi } : null
  }
  const cidr = value.match(/^([\d.]+)(?:\/(\d{1,2})|\s+([\d.]+))?$/)
  if (!cidr) return null
  const bits = cidr[2] !== undefined ? maskBits(cidr[2]) : cidr[3] !== undefined ? maskBits(cidr[3]) : 32
  return bits === null ? null : cidrRange(cidr[1], bits)
}

const ANY_RANGE: AddressRange = { lo: 0, hi: 0xffffffff }

/** A name from the config that may go into a command line: plain characters only, else a placeholder. */
export function cleanObjectName(name: string | null | undefined, placeholder = '<name>'): string {
  return name && /^[\w .\-/:@()+]{1,79}$/.test(name) && !/^\s|\s$/.test(name) ? name : placeholder
}

const isPublic = (ip: string | null): boolean => {
  const value = ip === null ? null : ipToInt(ip)
  if (value === null) return false
  const inside = (cidr: string) => {
    const range = parseRange(cidr)
    return range !== null && value >= range.lo && value <= range.hi
  }
  return !['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8', '0.0.0.0/8']
    .some(inside)
}

const WAN_NAME = /^(wan\d*|internet|outside|untrust\w*|isp\w*|external)$/i

// ---------------------------------------------------------------- detection

export function detectVendor(text: string): ConfigVendor | null {
  const head = text.slice(0, 20_000)
  if (/<config\b[^>]*version=/.test(head) || /<devices>\s*<entry\b/.test(head)) return 'panos'
  if (/^#config-version=/m.test(head) || /^config system (global|interface)\b/m.test(head)) return 'fortios'
  return null
}

// ---------------------------------------------------------------- FortiOS parser

export interface FortiTable {
  /** `set` lines of this level (key → values, quotes removed). */
  set: Map<string, string[]>
  /** `config <path>` sub-tables, by path ("system interface", "ipv6"...). */
  tables: Map<string, FortiTable>
  /** `edit <name>` entries, in order. */
  entries: { name: string; table: FortiTable }[]
}

const newTable = (): FortiTable => ({ set: new Map(), tables: new Map(), entries: [] })

/** Split a FortiOS CLI line into tokens, honouring double quotes and backslash escapes. */
export function fortiTokens(line: string): { tokens: string[]; open: boolean } {
  const tokens: string[] = []
  let current = ''
  let inQuote = false
  let has = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (inQuote) {
      if (c === '\\' && i + 1 < line.length) {
        current += line[++i]
      } else if (c === '"') {
        inQuote = false
      } else {
        current += c
      }
    } else if (c === '"') {
      inQuote = true
      has = true
    } else if (c === ' ' || c === '\t') {
      if (has || current) tokens.push(current)
      current = ''
      has = false
    } else {
      current += c
      has = true
    }
  }
  if (has || current) tokens.push(current)
  return { tokens, open: inQuote }
}

export function parseFortios(text: string): { root: FortiTable; masked: number; header: string | null } {
  const root = newTable()
  const stack: FortiTable[] = [root]
  // Config path of each stack level ("" for edit entries), to spot SNMP community names.
  const paths: string[] = ['']
  let masked = 0
  let header: string | null = null
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim()
    if (!line) continue
    if (line.startsWith('#')) {
      if (header === null && line.startsWith('#config-version=')) header = line.slice(16, 200)
      continue
    }
    let parsed = fortiTokens(line)
    // A quoted value can span lines (certificates, private keys, comments).
    while (parsed.open && i + 1 < lines.length) {
      line += `\n${lines[++i]}`
      parsed = fortiTokens(line)
    }
    const [verb, ...rest] = parsed.tokens
    const current = stack[stack.length - 1]
    switch (verb) {
      case 'config': {
        const path = rest.join(' ')
        let table: FortiTable
        // Inside an edit, sub-tables belong to the entry; at a table level they nest the same way.
        table = current.tables.get(path) ?? newTable()
        current.tables.set(path, table)
        stack.push(table)
        paths.push(path)
        break
      }
      case 'edit': {
        const table = newTable()
        current.entries.push({ name: rest.join(' ').slice(0, 200), table })
        stack.push(table)
        paths.push('')
        break
      }
      case 'next':
      case 'end':
        if (stack.length > 1) {
          stack.pop()
          paths.pop()
        }
        break
      case 'set': {
        const [key, ...values] = rest
        if (!key) break
        if (SECRET_KEY.test(key) || (key === 'name' && paths.includes('system snmp community'))) {
          masked++
          current.set.set(key.toLowerCase(), ['***'])
        } else {
          current.set.set(key.toLowerCase(), values.map((value) => value.slice(0, 500)))
        }
        break
      }
      default:
        break
    }
  }
  return { root, masked, header }
}

const fget = (table: FortiTable | undefined, key: string): string | null => table?.set.get(key)?.[0] ?? null
const fall = (table: FortiTable | undefined, key: string): string[] => table?.set.get(key) ?? []
const ftable = (root: FortiTable, path: string): FortiTable | undefined => {
  // Multi-VDOM configs wrap everything in "config vdom / edit root": use the first VDOM that has the table.
  const direct = root.tables.get(path)
  if (direct) return direct
  const vdom = root.tables.get('vdom')
  for (const entry of vdom?.entries ?? []) {
    const found = entry.table.tables.get(path)
    if (found) return found
  }
  const global = root.tables.get('global')
  return global?.tables.get(path)
}

// ---------------------------------------------------------------- proposal normalization

/** FortiOS proposal ("aes256-sha256", "aes128gcm-prfsha256", "aes256gcm", "chacha20poly1305") → enc/hash. */
export function fortiProposal(text: string): Proposal | null {
  const value = text.toLowerCase()
  const m = value.match(/^(des|3des|aes128|aes192|aes256|aes128gcm|aes256gcm|chacha20poly1305|aria128|aria192|aria256|seed|null)(?:-(?:prf)?(md5|sha1|sha256|sha384|sha512))?$/)
  if (!m) return null
  return { enc: m[1], hash: m[2] ?? null }
}

const PAN_ENC: Record<string, string> = {
  'des': 'des', '3des': '3des', 'aes-128-cbc': 'aes128', 'aes-192-cbc': 'aes192', 'aes-256-cbc': 'aes256',
  'aes-128-gcm': 'aes128gcm', 'aes-256-gcm': 'aes256gcm', 'aes-128-ccm': 'aes128ccm', 'null': 'null',
}

export function panProposals(encryptions: string[], hashes: string[]): Proposal[] {
  const out: Proposal[] = []
  for (const encName of encryptions) {
    const enc = PAN_ENC[encName.toLowerCase()]
    if (!enc) continue
    const list = hashes.length ? hashes : ['none']
    for (const hashName of list) {
      const hash = hashName.toLowerCase()
      out.push({ enc, hash: hash === 'none' ? null : hash })
    }
  }
  return out
}

const dhNumber = (text: string): number | null => {
  const m = text.toLowerCase().match(/^(?:group)?(\d{1,2})$/)
  return m ? Number(m[1]) : null
}

// ---------------------------------------------------------------- FortiOS model

const FORTI_SERVICES: Record<string, PortRange[]> = {
  ALL: [{ proto: 0, lo: 0, hi: 65535 }],
  HTTP: [{ proto: 6, lo: 80, hi: 80 }],
  HTTPS: [{ proto: 6, lo: 443, hi: 443 }],
  SSH: [{ proto: 6, lo: 22, hi: 22 }],
  DNS: [{ proto: 6, lo: 53, hi: 53 }, { proto: 17, lo: 53, hi: 53 }],
  SMB: [{ proto: 6, lo: 445, hi: 445 }],
  RDP: [{ proto: 6, lo: 3389, hi: 3389 }],
  ALL_TCP: [{ proto: 6, lo: 1, hi: 65535 }],
  ALL_UDP: [{ proto: 17, lo: 1, hi: 65535 }],
}

function fortiPorts(values: string[], proto: number): PortRange[] {
  const out: PortRange[] = []
  for (const value of values) {
    const dst = value.split(':')[0]
    const m = dst.match(/^(\d+)(?:-(\d+))?$/)
    if (m) out.push({ proto, lo: Number(m[1]), hi: Number(m[2] ?? m[1]) })
  }
  return out
}

function buildFortios(text: string): ConfigModel {
  const { root, masked, header } = parseFortios(text)
  const global = ftable(root, 'system global')
  const hostname = fget(global?.entries[0]?.table ?? global, 'hostname')
  const versionMatch = header?.match(/-(\d+\.\d+\.\d+)-/)

  const interfaces: Interface[] = (ftable(root, 'system interface')?.entries ?? []).map(({ name, table }) => {
    const ipValues = fall(table, 'ip')
    const ip = ipValues[0] && ipValues[0] !== '0.0.0.0' ? ipValues[0] : null
    const role = fget(table, 'role')
    return {
      name,
      ip,
      zone: null,
      wan: role === 'wan' || WAN_NAME.test(name) || isPublic(ip),
      access: fall(table, 'allowaccess').map((a) => a.toLowerCase()),
      mss: fget(table, 'tcp-mss') !== null && fget(table, 'tcp-mss') !== '0',
      tunnel: fget(table, 'type') === 'tunnel',
    }
  })

  const addresses = new Map<string, AddressRange[] | null>([['all', [ANY_RANGE]]])
  for (const { name, table } of ftable(root, 'firewall address')?.entries ?? []) {
    const type = fget(table, 'type') ?? 'ipmask'
    if (type === 'ipmask') {
      const subnet = fall(table, 'subnet')
      const range = subnet.length ? parseRange(subnet.join(' ')) : ANY_RANGE
      addresses.set(name, range ? [range] : null)
    } else if (type === 'iprange') {
      const range = parseRange(`${fget(table, 'start-ip')}-${fget(table, 'end-ip')}`)
      addresses.set(name, range ? [range] : null)
    } else {
      addresses.set(name, null)
    }
  }
  const addressGroups = new Map<string, string[]>()
  for (const { name, table } of ftable(root, 'firewall addrgrp')?.entries ?? []) addressGroups.set(name, fall(table, 'member'))

  const services = new Map<string, PortRange[]>(Object.entries(FORTI_SERVICES))
  for (const { name, table } of ftable(root, 'firewall service custom')?.entries ?? []) {
    const protocol = (fget(table, 'protocol') ?? 'TCP/UDP/SCTP').toUpperCase()
    if (protocol === 'IP' && (fget(table, 'protocol-number') ?? '0') === '0') {
      services.set(name, [{ proto: 0, lo: 0, hi: 65535 }])
    } else {
      services.set(name, [...fortiPorts(fall(table, 'tcp-portrange'), 6), ...fortiPorts(fall(table, 'udp-portrange'), 17)])
    }
  }
  const serviceGroups = new Map<string, string[]>()
  for (const { name, table } of ftable(root, 'firewall service group')?.entries ?? []) serviceGroups.set(name, fall(table, 'member'))

  const rules: Rule[] = (ftable(root, 'firewall policy')?.entries ?? []).map(({ name: id, table }, position) => ({
    id,
    name: fget(table, 'name'),
    position,
    enabled: fget(table, 'status') !== 'disable',
    from: fall(table, 'srcintf'),
    to: fall(table, 'dstintf'),
    src: fall(table, 'srcaddr'),
    dst: fall(table, 'dstaddr'),
    service: fall(table, 'service'),
    app: [],
    // FortiOS hides "set action deny" defaults only in `show`, so a missing action means deny.
    action: fget(table, 'action') === 'accept' ? 'allow' : 'deny',
    log: fget(table, 'logtraffic') !== 'disable',
    mss: fget(table, 'tcp-mss-sender') !== null || fget(table, 'tcp-mss-receiver') !== null,
  }))

  const p1ByName = new Map<string, FortiTable>()
  for (const { name, table } of ftable(root, 'vpn ipsec phase1-interface')?.entries ?? []) p1ByName.set(name, table)
  const tunnels: Tunnel[] = []
  for (const [name, p1] of p1ByName) {
    const p2s = (ftable(root, 'vpn ipsec phase2-interface')?.entries ?? []).filter((e) => fget(e.table, 'phase1name') === name)
    const p2 = p2s[0]?.table
    const subnet = (t: FortiTable | undefined, key: string): string[] => {
      const values = fall(t, key)
      if (!values.length) return ['0.0.0.0/0']
      const range = parseRange(values.join(' '))
      return range ? [`${intToIp(range.lo)}/${32 - Math.log2(range.hi - range.lo + 1)}`] : [values.join(' ')]
    }
    const pfsOn = fget(p2, 'pfs') !== 'disable'
    const life = (value: string | null, fallback: number) => (value !== null && /^\d+$/.test(value) ? Number(value) : fallback)
    tunnels.push({
      name,
      remoteGw: fget(p1, 'remote-gw'),
      localGw: fget(p1, 'local-gw'),
      ikeVersion: fget(p1, 'ike-version') === '2' ? 2 : 1,
      p1: fall(p1, 'proposal').map(fortiProposal).filter((p): p is Proposal => p !== null),
      p1Dh: (fall(p1, 'dhgrp').length ? fall(p1, 'dhgrp') : ['14', '5']).map(dhNumber).filter((n): n is number => n !== null),
      p1Life: life(fget(p1, 'keylife'), 86400),
      dpd: fget(p1, 'dpd') !== 'disable',
      p2: fall(p2, 'proposal').map(fortiProposal).filter((p): p is Proposal => p !== null),
      pfs: pfsOn ? (fall(p2, 'dhgrp').length ? fall(p2, 'dhgrp') : ['14', '5']).map(dhNumber).filter((n): n is number => n !== null) : [],
      p2Life: life(fget(p2, 'keylifeseconds'), 43200),
      local: p2s.flatMap((e) => subnet(e.table, 'src-subnet')),
      remote: p2s.flatMap((e) => subnet(e.table, 'dst-subnet')),
    })
  }

  const settings = ftable(root, 'system settings')
  const helpers = ftable(root, 'system session-helper')?.entries ?? []
  const sipHelper = helpers.some((e) => fget(e.table, 'name') === 'sip')
  const voipMode = fget(settings, 'default-voip-alg-mode') ?? 'proxy-based'
  const ttlTable = ftable(root, 'system session-ttl')
  const ttl = fget(ttlTable, 'default')

  const openAdmins = (ftable(root, 'system admin')?.entries ?? [])
    .filter(({ table }) => {
      for (let n = 1; n <= 10; n++) {
        const value = fall(table, `trusthost${n}`)
        if (value.length && value[0] !== '0.0.0.0') return false
      }
      const ip6 = fall(table, 'ip6-trusthost1')
      return !(ip6.length && ip6[0] !== '::/0')
    })
    .map((e) => e.name)

  const insecureMgmt = interfaces
    .filter((iface) => iface.access.some((a) => a === 'http' || a === 'telnet'))
    .map((iface) => `${iface.name} (${iface.access.filter((a) => a === 'http' || a === 'telnet').join(', ')})`)
  if (fget(global, 'admin-telnet') === 'enable' && !insecureMgmt.length) insecureMgmt.push('admin-telnet')

  return {
    vendor: 'fortios',
    hostname,
    version: versionMatch ? versionMatch[1] : null,
    masked,
    interfaces,
    addresses,
    addressGroups,
    services,
    serviceGroups,
    rules,
    tunnels,
    sessionTtl: ttl !== null && /^\d+$/.test(ttl) ? Number(ttl) : null,
    asymroute: fget(settings, 'asymroute') === 'enable',
    sipAlg: voipMode !== 'kernel-helper-based' || sipHelper,
    sipAlgDetail: voipMode !== 'kernel-helper-based' ? 'proxy' : sipHelper ? 'helper' : null,
    openAdmins,
    unusedAddresses: unused(text, addresses, addressGroups, rules),
    insecureMgmt,
  }
}

function unused(text: string, addresses: Map<string, unknown>, groups: Map<string, string[]>, rules: Rule[]): string[] {
  const used = new Set<string>()
  for (const rule of rules) for (const name of [...rule.src, ...rule.dst]) used.add(name)
  for (const members of groups.values()) for (const name of members) used.add(name)
  const out: string[] = []
  for (const name of addresses.keys()) {
    if (name === 'all' || name === 'any' || used.has(name)) continue
    // Referenced somewhere else (VIPs, routes, VPN selectors, NAT rules...): count quoted or <member> uses beyond the definition.
    const quoted = text.split(`"${name}"`).length - 1
    const member = text.split(`>${name}<`).length - 1
    if (quoted + member > 1) continue
    out.push(name)
  }
  return out
}

// ---------------------------------------------------------------- tiny XML parser (PAN-OS running-config)

export interface XmlElement {
  tag: string
  attrs: Record<string, string>
  children: XmlElement[]
  text: string
}

const decodeEntities = (text: string): string =>
  text.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-f]+);/gi, (_, entity: string) => {
    const lower = entity.toLowerCase()
    if (lower === 'lt') return '<'
    if (lower === 'gt') return '>'
    if (lower === 'amp') return '&'
    if (lower === 'quot') return '"'
    if (lower === 'apos') return "'"
    const code = lower.startsWith('#x') ? parseInt(lower.slice(2), 16) : parseInt(lower.slice(1), 10)
    return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : ''
  })

/** Enough XML for a PAN-OS config: elements, attributes, text, comments, CDATA. No DTDs, no namespaces. */
export function parseXml(text: string): XmlElement | null {
  const root: XmlElement = { tag: '#root', attrs: {}, children: [], text: '' }
  const stack: XmlElement[] = [root]
  const tagRe = /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<\/\s*([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g
  let last = 0
  let match: RegExpExecArray | null
  while ((match = tagRe.exec(text)) !== null) {
    const current = stack[stack.length - 1]
    if (match.index > last) current.text += decodeEntities(text.slice(last, match.index))
    last = tagRe.lastIndex
    if (match[1] !== undefined) {
      current.text += match[1]
    } else if (match[2] !== undefined) {
      if (stack.length > 1 && current.tag === match[2]) stack.pop()
    } else if (match[3] !== undefined) {
      const attrs: Record<string, string> = {}
      const attrRe = /([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
      let attr: RegExpExecArray | null
      while ((attr = attrRe.exec(match[4] ?? '')) !== null) attrs[attr[1]] = decodeEntities(attr[2] ?? attr[3] ?? '')
      const element: XmlElement = { tag: match[3], attrs, children: [], text: '' }
      current.children.push(element)
      if (match[5] !== '/') stack.push(element)
    }
  }
  return root.children[0] ?? null
}

const xchild = (el: XmlElement | null | undefined, ...path: string[]): XmlElement | null => {
  let current = el ?? null
  for (const tag of path) {
    current = current?.children.find((c) => c.tag === tag) ?? null
    if (!current) return null
  }
  return current
}
const xtext = (el: XmlElement | null | undefined, ...path: string[]): string | null => {
  const found = xchild(el, ...path)
  const text = found?.text.trim()
  return text ? text : null
}
const xentries = (el: XmlElement | null | undefined, ...path: string[]): XmlElement[] =>
  (xchild(el, ...path)?.children ?? []).filter((c) => c.tag === 'entry')
const xmembers = (el: XmlElement | null | undefined, ...path: string[]): string[] => {
  const found = xchild(el, ...path)
  if (!found) return []
  const members = found.children.filter((c) => c.tag === 'member').map((c) => c.text.trim())
  return members.length ? members : found.text.trim() ? [found.text.trim()] : []
}

function maskXml(el: XmlElement): number {
  let count = 0
  if (SECRET_KEY.test(el.tag) && (el.text.trim() || el.children.length)) {
    el.text = '***'
    el.children = []
    return 1
  }
  for (const child of el.children) count += maskXml(child)
  return count
}

// ---------------------------------------------------------------- PAN-OS model

const PAN_SERVICES: Record<string, PortRange[]> = {
  'any': [{ proto: 0, lo: 0, hi: 65535 }],
  'service-http': [{ proto: 6, lo: 80, hi: 80 }, { proto: 6, lo: 8080, hi: 8080 }],
  'service-https': [{ proto: 6, lo: 443, hi: 443 }],
}

function panPorts(text: string | null, proto: number): PortRange[] {
  if (!text) return []
  return text.split(',').flatMap((part) => {
    const m = part.trim().match(/^(\d+)(?:-(\d+))?$/)
    return m ? [{ proto, lo: Number(m[1]), hi: Number(m[2] ?? m[1]) }] : []
  })
}

const yes = (value: string | null) => value === 'yes'

function buildPanos(text: string): ConfigModel {
  const config = parseXml(text)
  if (!config) throw new Error('not xml')
  const masked = maskXml(config)
  const device = xentries(config, 'devices')[0] ?? null
  const vsys = xentries(device, 'vsys')
  const shared = xchild(config, 'shared')
  const scopes = [shared, ...vsys]

  const addresses = new Map<string, AddressRange[] | null>([['any', [ANY_RANGE]]])
  const addressGroups = new Map<string, string[]>()
  const services = new Map<string, PortRange[]>(Object.entries(PAN_SERVICES))
  const serviceGroups = new Map<string, string[]>()
  for (const scope of scopes) {
    for (const entry of xentries(scope, 'address')) {
      const name = entry.attrs.name ?? ''
      const netmask = xtext(entry, 'ip-netmask')
      const range = xtext(entry, 'ip-range')
      const parsed = netmask ? parseRange(netmask) : range ? parseRange(range) : null
      addresses.set(name, parsed ? [parsed] : null)
    }
    for (const entry of xentries(scope, 'address-group')) addressGroups.set(entry.attrs.name ?? '', xmembers(entry, 'static'))
    for (const entry of xentries(scope, 'service')) {
      services.set(entry.attrs.name ?? '', [
        ...panPorts(xtext(entry, 'protocol', 'tcp', 'port'), 6),
        ...panPorts(xtext(entry, 'protocol', 'udp', 'port'), 17),
      ])
    }
    for (const entry of xentries(scope, 'service-group')) serviceGroups.set(entry.attrs.name ?? '', xmembers(entry, 'members'))
  }

  const zoneOf = new Map<string, string>()
  for (const v of vsys) {
    for (const zone of xentries(v, 'zone')) {
      for (const member of [...xmembers(zone, 'network', 'layer3'), ...xmembers(zone, 'network', 'virtual-wire'), ...xmembers(zone, 'network', 'layer2')]) {
        zoneOf.set(member, zone.attrs.name ?? '')
      }
    }
  }

  const network = xchild(device, 'network')
  const profiles = new Map<string, string[]>()
  for (const entry of xentries(network, 'profiles', 'interface-management-profile')) {
    profiles.set(entry.attrs.name ?? '', ['https', 'ssh', 'http', 'telnet', 'snmp', 'ping', 'response-pages', 'userid-service']
      .filter((service) => yes(xtext(entry, service))))
  }

  const interfaces: Interface[] = []
  const addInterface = (entry: XmlElement, layer3: XmlElement | null, tunnel: boolean) => {
    const name = entry.attrs.name ?? ''
    const ipName = xentries(layer3, 'ip')[0]?.attrs.name ?? null
    const ipRange = ipName ? parseRange(ipName.split('/')[0]) : null
    const ip = ipRange && ipName ? ipName.split('/')[0] : null
    const zone = zoneOf.get(name) ?? null
    const profile = xtext(layer3, 'interface-management-profile')
    interfaces.push({
      name,
      ip,
      zone,
      wan: (zone !== null && WAN_NAME.test(zone)) || isPublic(ip),
      access: profile ? profiles.get(profile) ?? [] : [],
      mss: yes(xtext(layer3, 'adjust-tcp-mss', 'enable')),
      tunnel,
    })
  }
  for (const entry of xentries(network, 'interface', 'ethernet')) {
    const layer3 = xchild(entry, 'layer3')
    addInterface(entry, layer3, false)
    for (const unit of xentries(layer3, 'units')) addInterface(unit, unit, false)
  }
  for (const entry of xentries(network, 'interface', 'aggregate-ethernet')) addInterface(entry, xchild(entry, 'layer3'), false)
  for (const unit of xentries(network, 'interface', 'tunnel', 'units')) addInterface(unit, unit, true)

  const rules: Rule[] = []
  for (const v of vsys) {
    for (const entry of xentries(v, 'rulebase', 'security', 'rules')) {
      const action = xtext(entry, 'action') ?? 'allow'
      rules.push({
        id: entry.attrs.name ?? '',
        name: entry.attrs.name ?? null,
        position: rules.length,
        enabled: !yes(xtext(entry, 'disabled')),
        from: xmembers(entry, 'from'),
        to: xmembers(entry, 'to'),
        src: xmembers(entry, 'source'),
        dst: xmembers(entry, 'destination'),
        service: xmembers(entry, 'service'),
        app: xmembers(entry, 'application'),
        action: action === 'allow' ? 'allow' : 'deny',
        log: xtext(entry, 'log-end') !== 'no',
        mss: false,
      })
    }
  }

  const ikeProfiles = new Map<string, XmlElement>()
  for (const entry of xentries(network, 'ike', 'crypto-profiles', 'ike-crypto-profiles')) ikeProfiles.set(entry.attrs.name ?? '', entry)
  const ipsecProfiles = new Map<string, XmlElement>()
  for (const entry of xentries(network, 'ike', 'crypto-profiles', 'ipsec-crypto-profiles')) ipsecProfiles.set(entry.attrs.name ?? '', entry)
  const lifetime = (el: XmlElement | null): number | null => {
    const life = xchild(el, 'lifetime')
    const factor: Record<string, number> = { seconds: 1, minutes: 60, hours: 3600, days: 86400 }
    for (const [unit, mult] of Object.entries(factor)) {
      const value = xtext(life, unit)
      if (value && /^\d+$/.test(value)) return Number(value) * mult
    }
    return null
  }
  const gateways = new Map<string, XmlElement>()
  for (const entry of xentries(network, 'ike', 'gateway')) gateways.set(entry.attrs.name ?? '', entry)
  const tunnels: Tunnel[] = []
  for (const entry of xentries(network, 'tunnel', 'ipsec')) {
    const gwName = xentries(entry, 'auto-key', 'ike-gateway')[0]?.attrs.name ?? ''
    const gw = gateways.get(gwName) ?? null
    const version = xtext(gw, 'protocol', 'version') ?? 'ikev1'
    const ikeVersion = version === 'ikev1' ? 1 : 2
    const ikeProfile = ikeProfiles.get(xtext(gw, 'protocol', ikeVersion === 1 ? 'ikev1' : 'ikev2', 'ike-crypto-profile') ?? 'default') ?? null
    const ipsecProfile = ipsecProfiles.get(xtext(entry, 'auto-key', 'ipsec-crypto-profile') ?? 'default') ?? null
    const esp = xchild(ipsecProfile, 'esp')
    const pfsGroup = xtext(ipsecProfile, 'dh-group') ?? 'group2'
    const proxies = xentries(entry, 'auto-key', 'proxy-id')
    const localIp = xentries(gw, 'local-address', 'ip')[0]?.attrs.name ?? xtext(gw, 'local-address', 'ip')
    const dpdPath = ikeVersion === 1 ? ['protocol', 'ikev1', 'dpd', 'enable'] : ['protocol', 'ikev2', 'dpd', 'enable']
    tunnels.push({
      name: entry.attrs.name ?? '',
      remoteGw: xtext(gw, 'peer-address', 'ip'),
      localGw: localIp ? localIp.split('/')[0] : null,
      ikeVersion,
      p1: panProposals(xmembers(ikeProfile, 'encryption'), xmembers(ikeProfile, 'hash')),
      p1Dh: xmembers(ikeProfile, 'dh-group').map(dhNumber).filter((n): n is number => n !== null),
      p1Life: lifetime(ikeProfile),
      dpd: xtext(gw, ...dpdPath) === null ? null : yes(xtext(gw, ...dpdPath)),
      p2: panProposals(xmembers(esp, 'encryption'), xmembers(esp, 'authentication')),
      pfs: pfsGroup === 'no-pfs' ? [] : [dhNumber(pfsGroup)].filter((n): n is number => n !== null),
      p2Life: lifetime(ipsecProfile),
      local: proxies.length ? proxies.map((p) => xtext(p, 'local') ?? '0.0.0.0/0') : ['0.0.0.0/0'],
      remote: proxies.length ? proxies.map((p) => xtext(p, 'remote') ?? '0.0.0.0/0') : ['0.0.0.0/0'],
    })
  }

  const system = xchild(device, 'deviceconfig', 'system')
  const session = xchild(device, 'deviceconfig', 'setting', 'session')
  const ttl = xtext(session, 'timeout-tcp')
  const sipOverride = xentries(shared, 'alg-override', 'application').find((e) => e.attrs.name === 'sip')
  const sipDisabled = yes(xtext(sipOverride, 'alg-disabled'))
  const permitted = xentries(system, 'permitted-ip')
  const insecureMgmt = interfaces
    .filter((iface) => iface.access.some((a) => a === 'http' || a === 'telnet'))
    .map((iface) => `${iface.name} (${iface.access.filter((a) => a === 'http' || a === 'telnet').join(', ')})`)
  const service = xchild(system, 'service')
  if (xtext(service, 'disable-telnet') === 'no') insecureMgmt.push('management: telnet')
  if (xtext(service, 'disable-http') === 'no') insecureMgmt.push('management: http')

  return {
    vendor: 'panos',
    hostname: xtext(system, 'hostname'),
    version: config.attrs.version ?? null,
    masked,
    interfaces,
    addresses,
    addressGroups,
    services,
    serviceGroups,
    rules,
    tunnels,
    sessionTtl: ttl && /^\d+$/.test(ttl) ? Number(ttl) : null,
    asymroute: false,
    sipAlg: !sipDisabled,
    sipAlgDetail: sipDisabled ? null : 'alg',
    openAdmins: device && permitted.length === 0 ? ['management'] : [],
    unusedAddresses: unused(text, addresses, addressGroups, rules),
    insecureMgmt,
  }
}

export interface ParsedConfig {
  vendor: ConfigVendor | null
  model: ConfigModel | null
  truncated: boolean
}

export function parseConfig(input: string): ParsedConfig {
  const truncated = input.length > MAX_CONFIG_CHARS
  const text = truncated ? input.slice(0, MAX_CONFIG_CHARS) : input
  const vendor = detectVendor(text)
  if (!vendor) return { vendor: null, model: null, truncated }
  try {
    return { vendor, model: vendor === 'fortios' ? buildFortios(text) : buildPanos(text), truncated }
  } catch {
    return { vendor, model: null, truncated }
  }
}

// ---------------------------------------------------------------- matching

type Tri = 'yes' | 'no' | 'maybe'

function expand(names: string[], groups: Map<string, string[]>, depth = 0): string[] {
  if (depth > 8) return names
  return names.flatMap((name) => (groups.has(name) ? expand(groups.get(name) ?? [], groups, depth + 1) : [name]))
}

function addressMatch(model: ConfigModel, names: string[], ip: number | null): Tri {
  if (names.length === 0) return 'maybe'
  let result: Tri = 'no'
  for (const name of expand(names, model.addressGroups)) {
    if (name === 'all' || name === 'any') return 'yes'
    const direct = parseRange(name) // PAN-OS rules may hold a literal address.
    const ranges = model.addresses.has(name) ? model.addresses.get(name) ?? null : direct ? [direct] : null
    if (ranges === null || ip === null) {
      result = 'maybe'
      continue
    }
    if (ranges.some((r) => ip >= r.lo && ip <= r.hi)) return 'yes'
  }
  return result
}

function serviceMatch(model: ConfigModel, rule: Rule, proto: number, port: number): Tri {
  if (model.vendor === 'panos') {
    const appAny = rule.app.length === 0 || rule.app.includes('any')
    if (rule.service.includes('application-default')) return appAny ? 'yes' : 'maybe'
    const base = portMatch(model, rule.service, proto, port)
    return base === 'yes' && !appAny ? 'maybe' : base
  }
  return portMatch(model, rule.service, proto, port)
}

function portMatch(model: ConfigModel, names: string[], proto: number, port: number): Tri {
  if (names.length === 0) return 'maybe'
  let result: Tri = 'no'
  for (const name of expand(names, model.serviceGroups)) {
    const ranges = model.services.get(name)
    if (!ranges) {
      result = 'maybe'
      continue
    }
    if (ranges.some((r) => (r.proto === 0 || r.proto === proto) && port >= r.lo && port <= r.hi)) return 'yes'
  }
  return result
}

const both = (a: Tri, b: Tri, c: Tri): Tri => (a === 'no' || b === 'no' || c === 'no' ? 'no' : a === 'yes' && b === 'yes' && c === 'yes' ? 'yes' : 'maybe')

export interface PolicyLookup {
  /** First enabled rule that certainly matches, or null (then the implicit deny applies unless a "maybe" rule catches it). */
  rule: Rule | null
  /** Enabled rules above it that may match (unresolved objects, App-ID, FQDN). */
  maybe: Rule[]
}

/** Which rule a new TCP/UDP flow hits, ignoring interfaces and zones (the capture does not say which ones). */
export function lookupPolicy(model: ConfigModel, src: string | null, dst: string, proto: number, port: number): PolicyLookup {
  const srcInt = src ? ipToInt(src) : null
  const dstInt = ipToInt(dst)
  const maybe: Rule[] = []
  for (const rule of model.rules) {
    if (!rule.enabled) continue
    const result = both(
      src ? addressMatch(model, rule.src, srcInt) : rule.src.some((n) => n === 'all' || n === 'any') ? 'yes' : 'maybe',
      addressMatch(model, rule.dst, dstInt),
      serviceMatch(model, rule, proto, port),
    )
    if (result === 'yes') return { rule, maybe }
    if (result === 'maybe' && maybe.length < 5) maybe.push(rule)
  }
  return { rule: null, maybe }
}

// ---------------------------------------------------------------- findings

export type ConfigFindingCode =
  | 'anyAny' | 'noLog' | 'shadowed' | 'adminWan' | 'insecureMgmt' | 'openAdmins' | 'unusedObjects' | 'sessionTtl' | 'asymroute'
  | 'mssMissing' | 'mssSomewhere' | 'sipAlg' | 'policyAllow' | 'policyDeny' | 'policyImplicit' | 'ikeOtherSide'
  | 'vpnNotPaired' | 'vpnVersion' | 'vpnP1' | 'vpnDh' | 'vpnP2' | 'vpnPfs' | 'vpnSelectors' | 'vpnDpd' | 'vpnLifetime'

export const CONFIG_FINDING_CODES: ConfigFindingCode[] = [
  'anyAny', 'noLog', 'shadowed', 'adminWan', 'insecureMgmt', 'openAdmins', 'unusedObjects', 'sessionTtl', 'asymroute',
  'mssMissing', 'mssSomewhere', 'sipAlg', 'policyAllow', 'policyDeny', 'policyImplicit', 'ikeOtherSide',
  'vpnNotPaired', 'vpnVersion', 'vpnP1', 'vpnDh', 'vpnP2', 'vpnPfs', 'vpnSelectors', 'vpnDpd', 'vpnLifetime',
]

export interface ConfigFinding {
  code: ConfigFindingCode
  severity: ConfigSeverity
  /** Values for the i18n strings (names from the config: untrusted, rendered as text). */
  params: Record<string, string | number>
  /** CLI that fixes it, when there is a safe template. Names that fail cleanObjectName stay placeholders. */
  fix: string[]
  /** True when the finding comes from the capture (shown first and marked). */
  fromCapture: boolean
}

const RANK: Record<ConfigSeverity, number> = { critical: 0, warning: 1, info: 2 }
const list = (items: string[]): string => {
  const shown = items.slice(0, MAX_LIST).join(', ')
  return items.length > MAX_LIST ? `${shown} (+${items.length - MAX_LIST})` : shown
}
const ruleLabel = (rule: Rule): string => (rule.name && rule.name !== rule.id ? `${rule.id} «${rule.name}»` : rule.id)
const isAny = (values: string[]) => values.some((v) => v === 'all' || v === 'any')
const isAnyService = (values: string[]) => values.some((v) => v === 'ALL' || v === 'any')

function hygiene(model: ConfigModel): ConfigFinding[] {
  const out: ConfigFinding[] = []
  const fortios = model.vendor === 'fortios'
  const enabled = model.rules.filter((r) => r.enabled)

  const anyAny = enabled.filter((r) => r.action === 'allow' && isAny(r.src) && isAny(r.dst) && isAnyService(r.service)
    && (fortios || r.app.length === 0 || r.app.includes('any')))
  const wanNames = new Set(model.interfaces.filter((i) => i.wan).flatMap((i) => [i.name, ...(i.zone ? [i.zone] : [])]))
  for (const rule of anyAny.slice(0, MAX_LIST)) {
    // Outbound internet access with "any" is common practice: still worth a look, but not a warning.
    const outbound = rule.to.length > 0 && rule.to.every((name) => wanNames.has(name)) && !rule.from.some((name) => wanNames.has(name) || name === 'any')
    out.push({
      code: 'anyAny', severity: outbound ? 'info' : 'warning', fromCapture: false,
      params: { rule: ruleLabel(rule), from: list(rule.from), to: list(rule.to) },
      fix: [],
    })
  }

  const noLog = enabled.filter((r) => r.action === 'allow' && !r.log)
  if (noLog.length) {
    const fix = fortios
      ? ['config firewall policy', ...noLog.slice(0, MAX_LIST).flatMap((r) => [`    edit ${/^\d+$/.test(r.id) ? r.id : '<id>'}`, '        set logtraffic all', '    next']), 'end']
      : noLog.slice(0, MAX_LIST).map((r) => `set rulebase security rules "${cleanObjectName(r.id)}" log-end yes`)
    out.push({ code: 'noLog', severity: 'info', fromCapture: false, params: { count: noLog.length, list: list(noLog.map(ruleLabel)) }, fix })
  }

  // A rule is shadowed when an enabled rule above it covers everything it matches (same or "any" interfaces/zones, any addresses, any service).
  const covers = (a: string[], b: string[]) => isAny(a) || b.every((x) => a.includes(x))
  let shadowedCount = 0
  for (let i = 0; i < enabled.length && shadowedCount < MAX_LIST; i++) {
    const rule = enabled[i]
    const by = enabled.slice(0, i).find((above) => covers(above.from, rule.from) && covers(above.to, rule.to)
      && isAny(above.src) && isAny(above.dst) && isAnyService(above.service)
      && (fortios || above.app.length === 0 || above.app.includes('any')))
    if (by) {
      shadowedCount++
      out.push({ code: 'shadowed', severity: 'warning', fromCapture: false, params: { rule: ruleLabel(rule), by: ruleLabel(by) }, fix: [] })
    }
  }

  const adminProtocols = ['https', 'http', 'ssh', 'telnet', 'snmp']
  for (const iface of model.interfaces.filter((i) => i.wan)) {
    const exposed = iface.access.filter((a) => adminProtocols.includes(a))
    if (!exposed.length) continue
    const keep = iface.access.filter((a) => !exposed.includes(a) && /^[a-z0-9-]+$/.test(a))
    const name = cleanObjectName(iface.name, '<interface>')
    const panIface = /^ethernet\d+\/\d+$/.test(iface.name) ? iface.name : '<ethernet1/1>'
    const fix = fortios
      ? ['config system interface', `    edit "${name}"`, keep.length ? `        set allowaccess ${keep.join(' ')}` : '        unset allowaccess', '    next', 'end']
      : ['set network profiles interface-management-profile ping-only ping yes', `set network interface ethernet ${panIface} layer3 interface-management-profile ping-only`]
    out.push({ code: 'adminWan', severity: 'critical', fromCapture: false, params: { iface: iface.name, protocols: exposed.join(', ') }, fix })
  }

  if (model.insecureMgmt.length) {
    out.push({ code: 'insecureMgmt', severity: 'warning', fromCapture: false, params: { list: list(model.insecureMgmt) }, fix: [] })
  }
  if (model.openAdmins.length) {
    out.push({
      code: 'openAdmins', severity: 'info', fromCapture: false,
      params: { list: list(model.openAdmins), vendor: model.vendor },
      fix: fortios
        ? ['config system admin', `    edit "${cleanObjectName(model.openAdmins[0], '<admin>')}"`, '        set trusthost1 <admin-network> <mask>', '    next', 'end']
        : ['set deviceconfig system permitted-ip <admin-network>/<bits>'],
    })
  }
  if (model.unusedAddresses.length) {
    out.push({ code: 'unusedObjects', severity: 'info', fromCapture: false, params: { count: model.unusedAddresses.length, list: list(model.unusedAddresses) }, fix: [] })
  }
  if (model.sessionTtl !== null && model.sessionTtl > SESSION_TTL_HIGH) {
    out.push({
      code: 'sessionTtl', severity: 'info', fromCapture: false, params: { seconds: model.sessionTtl },
      fix: fortios ? ['config system session-ttl', '    set default 3600', 'end'] : ['set deviceconfig setting session timeout-tcp 3600'],
    })
  }
  if (model.asymroute) {
    out.push({ code: 'asymroute', severity: 'warning', fromCapture: false, params: {}, fix: ['config system settings', '    set asymroute disable', 'end'] })
  }
  return out
}

const MSS_TYPES = new Set(['mss_not_clamped', 'tunnel_mtu_inferred', 'df_exceeds_tunnel_mtu', 'pmtud_blackhole', 'icmp_frag_needed', 'ipsec_outer_fragmentation'])
const isSip = (type: string) => type.startsWith('sip_') || type === 'rtp_one_way'
const isIke = (type: string) => type.startsWith('ike_') || type === 'esp_one_way'
const BLOCK_TYPES = new Set(['tcp_syn_rst', 'tcp_syn_unanswered'])

function blockedTarget(issue: Issue): { src: string | null; dst: string; port: number } | null {
  const ev = issue.evidence
  const label = issue.conversation ?? ''
  const m = label.match(/^\[?([0-9a-fA-F:.]+?)\]?:(\d+) <-> \[?([0-9a-fA-F:.]+?)\]?:(\d+)$/)
  const dst = (typeof ev['dst'] === 'string' ? cleanHost(ev['dst']) : null) ?? (m ? cleanHost(m[3]) : null)
  const portText = typeof ev['dst_port'] === 'number' ? String(ev['dst_port']) : m ? m[4] : null
  const port = portText ? cleanPort(portText) : null
  const clients = Array.isArray(ev['clients']) ? ev['clients'] : []
  const src = (typeof clients[0] === 'string' ? cleanHost(clients[0]) : null) ?? (m ? cleanHost(m[1]) : null)
  if (!dst || !port || ipToInt(dst) === null) return null
  return { src: src && ipToInt(src) !== null ? src : null, dst, port: Number(port) }
}

function fromCaptureFindings(model: ConfigModel, issues: Issue[], hasSecond: boolean): ConfigFinding[] {
  const out: ConfigFinding[] = []
  const fortios = model.vendor === 'fortios'
  const mssIssue = issues.find((i) => MSS_TYPES.has(i.type))
  if (mssIssue) {
    const rulesWithMss = model.rules.filter((r) => r.enabled && r.mss)
    const ifacesWithMss = model.interfaces.filter((i) => i.mss)
    if (!rulesWithMss.length && !ifacesWithMss.length) {
      out.push({ code: 'mssMissing', severity: 'warning', fromCapture: true, params: { issue: mssIssue.title }, fix: [] })
    } else {
      out.push({
        code: 'mssSomewhere', severity: 'info', fromCapture: true,
        params: { issue: mssIssue.title, list: list([...rulesWithMss.map(ruleLabel), ...ifacesWithMss.map((i) => i.name)]) },
        fix: [],
      })
    }
  }
  const sipIssue = issues.find((i) => isSip(i.type))
  if (sipIssue && model.sipAlg) {
    const fix = fortios
      ? model.sipAlgDetail === 'proxy'
        ? ['config system settings', '    set default-voip-alg-mode kernel-helper-based', 'end', '# then remove the sip entry from "config system session-helper"']
        : ['config system session-helper', '    delete <id-of-sip-entry>', 'end']
      : ['set shared alg-override application sip alg-disabled yes']
    out.push({ code: 'sipAlg', severity: 'warning', fromCapture: true, params: { issue: sipIssue.title, mode: model.sipAlgDetail ?? '' }, fix })
  }
  const seen = new Set<string>()
  for (const issue of issues.filter((i) => BLOCK_TYPES.has(i.type))) {
    const target = blockedTarget(issue)
    if (!target) continue
    const key = `${target.dst}:${target.port}`
    if (seen.has(key) || seen.size >= 5) continue
    seen.add(key)
    const { rule, maybe } = lookupPolicy(model, target.src, target.dst, 6, target.port)
    const params = {
      target: key,
      source: target.src ?? '?',
      rule: rule ? ruleLabel(rule) : '',
      maybe: maybe.length ? list(maybe.map(ruleLabel)) : '',
    }
    if (!rule) out.push({ code: 'policyImplicit', severity: 'critical', fromCapture: true, params, fix: [] })
    else if (rule.action === 'deny') out.push({ code: 'policyDeny', severity: 'critical', fromCapture: true, params, fix: [] })
    else out.push({ code: 'policyAllow', severity: 'info', fromCapture: true, params, fix: [] })
  }
  const ikeIssue = issues.find((i) => isIke(i.type))
  if (ikeIssue && !hasSecond && model.tunnels.length) {
    out.push({ code: 'ikeOtherSide', severity: 'info', fromCapture: true, params: { issue: ikeIssue.title, count: model.tunnels.length }, fix: [] })
  }
  return out
}

// ---------------------------------------------------------------- comparing the two ends of a VPN

const propKey = (p: Proposal) => `${p.enc}/${p.hash ?? '-'}`
const propText = (list: Proposal[]) => (list.length ? list.map((p) => (p.hash ? `${p.enc}-${p.hash}` : p.enc)).join(' ') : '?')

function ownIps(model: ConfigModel): Set<string> {
  return new Set(model.interfaces.map((i) => i.ip).filter((ip): ip is string => ip !== null))
}

/** Pairs tunnels whose remote gateway is an address of the other config (or the only tunnel on each side). */
export function pairTunnels(a: ConfigModel, b: ConfigModel): [Tunnel, Tunnel][] {
  const ipsA = ownIps(a)
  const ipsB = ownIps(b)
  const pairs: [Tunnel, Tunnel][] = []
  for (const ta of a.tunnels) {
    const tb = b.tunnels.find((t) => (ta.remoteGw !== null && (ipsB.has(ta.remoteGw) || t.localGw === ta.remoteGw))
      && (t.remoteGw === null || ipsA.has(t.remoteGw) || ta.localGw === t.remoteGw || t.remoteGw === '0.0.0.0'))
    if (tb) pairs.push([ta, tb])
  }
  if (!pairs.length && a.tunnels.length === 1 && b.tunnels.length === 1) pairs.push([a.tunnels[0], b.tunnels[0]])
  return pairs
}

const sameSet = (x: string[], y: string[]) => x.length === y.length && x.every((v) => y.includes(v))
const normNet = (cidr: string): string => {
  const range = parseRange(cidr)
  if (!range) return cidr
  const bits = 32 - Math.round(Math.log2(range.hi - range.lo + 1))
  return `${intToIp(range.lo)}/${bits}`
}

export function compareVpn(a: ConfigModel, b: ConfigModel): ConfigFinding[] {
  const out: ConfigFinding[] = []
  const pairs = pairTunnels(a, b)
  if (!pairs.length) {
    if (a.tunnels.length || b.tunnels.length) {
      out.push({ code: 'vpnNotPaired', severity: 'info', fromCapture: false, params: { a: a.tunnels.length, b: b.tunnels.length }, fix: [] })
    }
    return out
  }
  for (const [ta, tb] of pairs) {
    const base = { tunnel: `${ta.name} ↔ ${tb.name}` }
    const push = (code: ConfigFindingCode, severity: ConfigSeverity, params: Record<string, string | number>) =>
      out.push({ code, severity, fromCapture: false, params: { ...base, ...params }, fix: [] })
    if (ta.ikeVersion !== null && tb.ikeVersion !== null && ta.ikeVersion !== tb.ikeVersion) {
      push('vpnVersion', 'critical', { a: `IKEv${ta.ikeVersion}`, b: `IKEv${tb.ikeVersion}` })
    }
    const p1b = new Set(tb.p1.map(propKey))
    if (ta.p1.length && tb.p1.length && !ta.p1.some((p) => p1b.has(propKey(p)))) {
      push('vpnP1', 'critical', { a: propText(ta.p1), b: propText(tb.p1) })
    }
    if (ta.p1Dh.length && tb.p1Dh.length && !ta.p1Dh.some((g) => tb.p1Dh.includes(g))) {
      push('vpnDh', 'critical', { a: ta.p1Dh.join(' '), b: tb.p1Dh.join(' ') })
    }
    const p2b = new Set(tb.p2.map(propKey))
    if (ta.p2.length && tb.p2.length && !ta.p2.some((p) => p2b.has(propKey(p)))) {
      push('vpnP2', 'critical', { a: propText(ta.p2), b: propText(tb.p2) })
    }
    if ((ta.pfs.length === 0) !== (tb.pfs.length === 0) || (ta.pfs.length && tb.pfs.length && !ta.pfs.some((g) => tb.pfs.includes(g)))) {
      push('vpnPfs', 'critical', { a: ta.pfs.length ? ta.pfs.join(' ') : 'off', b: tb.pfs.length ? tb.pfs.join(' ') : 'off' })
    }
    const la = ta.local.map(normNet)
    const ra = ta.remote.map(normNet)
    const lb = tb.local.map(normNet)
    const rb = tb.remote.map(normNet)
    if (!sameSet(la, rb) || !sameSet(ra, lb)) {
      push('vpnSelectors', 'critical', { aLocal: la.join(' '), aRemote: ra.join(' '), bLocal: lb.join(' '), bRemote: rb.join(' ') })
    }
    if (ta.dpd !== null && tb.dpd !== null && ta.dpd !== tb.dpd) push('vpnDpd', 'info', { a: ta.dpd ? 'on' : 'off', b: tb.dpd ? 'on' : 'off' })
    if (ta.p2Life !== null && tb.p2Life !== null && ta.p2Life !== tb.p2Life) {
      push('vpnLifetime', 'info', { a: ta.p2Life, b: tb.p2Life })
    }
  }
  return out
}

// ---------------------------------------------------------------- entry point

export interface Review {
  findings: ConfigFinding[]
}

/** Every finding for one config, plus the VPN comparison when a second config (the other end) is given. */
export function reviewConfig(model: ConfigModel, issues: Issue[] = [], other: ConfigModel | null = null): Review {
  const findings = [
    ...fromCaptureFindings(model, issues, other !== null),
    ...(other ? compareVpn(model, other) : []),
    ...hygiene(model),
  ]
  findings.sort((x, y) => Number(y.fromCapture) - Number(x.fromCapture) || RANK[x.severity] - RANK[y.severity])
  return { findings }
}
