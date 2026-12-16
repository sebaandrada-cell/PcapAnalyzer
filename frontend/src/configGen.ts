// Firewall configuration generator: deterministic templates for FortiOS and
// PAN-OS filled from a guided form. Nothing here applies anything: the result
// is text for the technician to review and paste.
//
// Every value is validated by its kind before it reaches a line; an empty or
// invalid value stays a <placeholder>. Secrets are never put in the output.
// Every generated line is then checked against the command grammar below
// (checkSyntax), so a template bug shows up as an error instead of a bad paste.
// Pure module: `node --test src/configGen.test.ts`.
import { cleanObjectName, ipToInt, parseRange, type ConfigModel, type ConfigVendor } from './configReview.ts'

export const TEMPLATES = ['publish', 'vpn', 'rule', 'mss', 'dhcpRelay', 'vlan'] as const
export type Template = (typeof TEMPLATES)[number]

export type FieldKind =
  | 'name' | 'iface' | 'zone' | 'ip' | 'cidr' | 'cidrList' | 'ipList' | 'srcCidr' | 'port' | 'proto' | 'protoAny'
  | 'action' | 'number' | 'vlanId' | 'mss' | 'cipher'

export interface FieldSpec {
  key: string
  kind: FieldKind
  required: boolean
  /** Only shown for this vendor. */
  vendor?: ConfigVendor
  default?: string
}

const F = (key: string, kind: FieldKind, required = true, extra: Partial<FieldSpec> = {}): FieldSpec =>
  ({ key, kind, required, ...extra })

export const TEMPLATE_FIELDS: Record<Template, FieldSpec[]> = {
  publish: [
    F('name', 'name'), F('extIface', 'iface'), F('extZone', 'zone', true, { vendor: 'panos' }),
    F('extIp', 'ip'), F('proto', 'proto', true, { default: 'tcp' }), F('extPort', 'port'),
    F('intIp', 'ip'), F('intPort', 'port', false), F('intIface', 'iface', true, { vendor: 'fortios' }),
    F('intZone', 'zone', true, { vendor: 'panos' }), F('src', 'srcCidr', false, { default: 'any' }),
  ],
  vpn: [
    F('name', 'name'), F('wanIface', 'iface'), F('peerIp', 'ip'), F('localNets', 'cidrList'),
    F('remoteNets', 'cidrList'), F('lanIface', 'iface', true, { vendor: 'fortios' }),
    F('lanZone', 'zone', true, { vendor: 'panos' }), F('vpnZone', 'zone', true, { vendor: 'panos', default: 'vpn' }),
    F('tunnelId', 'number', true, { vendor: 'panos', default: '1' }),
    F('vr', 'name', true, { vendor: 'panos', default: 'default' }), F('cipher', 'cipher', true, { default: 'aes256-sha256' }),
    F('dh', 'number', true, { default: '14' }),
  ],
  rule: [
    F('name', 'name'), F('fromIface', 'iface', true, { vendor: 'fortios' }), F('toIface', 'iface', true, { vendor: 'fortios' }),
    F('fromZone', 'zone', true, { vendor: 'panos' }), F('toZone', 'zone', true, { vendor: 'panos' }),
    F('src', 'srcCidr', false, { default: 'any' }), F('dst', 'srcCidr', false, { default: 'any' }),
    F('proto', 'protoAny', true, { default: 'tcp' }), F('port', 'port', false), F('action', 'action', true, { default: 'accept' }),
  ],
  mss: [F('iface', 'iface'), F('mss', 'mss', true, { default: '1360' })],
  dhcpRelay: [F('iface', 'iface'), F('servers', 'ipList')],
  vlan: [
    F('name', 'name', true, { vendor: 'fortios' }), F('parent', 'iface'), F('vlanId', 'vlanId'), F('ip', 'cidr'),
    F('zone', 'zone', true, { vendor: 'panos' }), F('vr', 'name', true, { vendor: 'panos', default: 'default' }),
  ],
}

export const CIPHERS = ['aes256-sha256', 'aes128-sha256', 'aes256gcm'] as const
export const DH_GROUPS = ['14', '19', '20', '21'] as const

export type Values = Record<string, string>

export interface FieldIssue {
  field: string
  /** i18n code under configGen.error.* */
  code: 'required' | 'invalid' | 'notInConfig' | 'exists' | 'tooLong'
}

export interface GenResult {
  apply: string[]
  undo: string[]
  /** Fields that are missing or wrong (the line keeps a placeholder). */
  errors: FieldIssue[]
  /** Things worth a look that do not block (interface not in the uploaded config...). */
  warnings: FieldIssue[]
  /** i18n codes under configGen.review.*: lines that depend on the version or on details the form cannot know. */
  review: string[]
  /** Generated lines that the grammar did not recognise. Always empty unless a template is wrong. */
  unknown: string[]
}

// ---------------------------------------------------------------- validation

interface Cidr { ip: string; bits: number; mask: string }

const maskOf = (bits: number): string => {
  const value = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.')
}

/** "10.0.0.0/24", "10.0.0.0 255.255.255.0" or a single address, as network + prefix. */
export function cleanCidr(value: string): Cidr | null {
  const text = value.trim()
  if (!/^[\d./ ]+$/.test(text)) return null
  const range = parseRange(text)
  if (!range) return null
  const size = range.hi - range.lo + 1
  const bits = 32 - Math.log2(size)
  if (!Number.isInteger(bits)) return null
  const ip = [range.lo >>> 24, (range.lo >>> 16) & 255, (range.lo >>> 8) & 255, range.lo & 255].join('.')
  return { ip, bits, mask: maskOf(bits) }
}

/** An interface address: keeps the host part ("10.10.20.1/24"). */
function hostCidr(value: string): Cidr | null {
  const m = value.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2})|\s+(\d{1,3}(?:\.\d{1,3}){3}))$/)
  if (!m || ipToInt(m[1]) === null) return null
  const net = cleanCidr(m[2] !== undefined ? `${m[1]}/${m[2]}` : `${m[1]} ${m[3]}`)
  return net ? { ip: m[1], bits: net.bits, mask: net.mask } : null
}

const cleanIp = (value: string): string | null => (ipToInt(value.trim()) !== null ? value.trim() : null)
const cleanPortValue = (value: string): string | null =>
  /^\d{1,5}$/.test(value.trim()) && Number(value) >= 1 && Number(value) <= 65535 ? String(Number(value)) : null
/** Interface and zone names: what FortiOS and PAN-OS accept, no quotes or spaces. */
const cleanIfName = (value: string): string | null => (/^[A-Za-z0-9][\w./:-]{0,62}$/.test(value.trim()) ? value.trim() : null)
/** Object names: letters, digits, dot, dash, underscore (fits both vendors). */
const cleanName = (value: string, max: number): string | null =>
  /^[A-Za-z0-9][\w.-]*$/.test(value.trim()) && value.trim().length <= max ? value.trim() : null

const NAME_MAX: Record<ConfigVendor, number> = { fortios: 35, panos: 31 }

export interface Clean {
  ok: boolean
  value: string | null
}

function check(kind: FieldKind, raw: string, vendor: ConfigVendor): Clean {
  const value = raw.trim()
  const ok = (v: string | null): Clean => ({ ok: v !== null, value: v })
  switch (kind) {
    case 'name': return ok(cleanName(value, NAME_MAX[vendor]))
    case 'iface':
    case 'zone': return ok(cleanIfName(value))
    case 'ip': return ok(cleanIp(value))
    case 'cidr': return ok(hostCidr(value) ? value : null)
    case 'srcCidr': return ok(/^(any|all)$/i.test(value) ? 'any' : cleanCidr(value) ? value : null)
    case 'cidrList': {
      const parts = value.split(/[,;\s]+(?=\d)/).map((p) => p.trim()).filter(Boolean)
      return ok(parts.length > 0 && parts.length <= 16 && parts.every((p) => cleanCidr(p)) ? parts.join(', ') : null)
    }
    case 'ipList': {
      const parts = value.split(/[,;\s]+/).filter(Boolean)
      return ok(parts.length > 0 && parts.length <= 8 && parts.every((p) => cleanIp(p)) ? parts.join(', ') : null)
    }
    case 'port': return ok(cleanPortValue(value))
    case 'proto': return ok(/^(tcp|udp)$/i.test(value) ? value.toLowerCase() : null)
    case 'protoAny': return ok(/^(tcp|udp|any)$/i.test(value) ? value.toLowerCase() : null)
    case 'action': return ok(/^(accept|deny)$/i.test(value) ? value.toLowerCase() : null)
    case 'number': return ok(/^\d{1,4}$/.test(value) ? String(Number(value)) : null)
    case 'vlanId': return ok(/^\d{1,4}$/.test(value) && Number(value) >= 1 && Number(value) <= 4094 ? String(Number(value)) : null)
    case 'mss': return ok(/^\d{3,4}$/.test(value) && Number(value) >= 536 && Number(value) <= 1460 ? String(Number(value)) : null)
    case 'cipher': return ok((CIPHERS as readonly string[]).includes(value) ? value : null)
  }
}

export function fieldsFor(template: Template, vendor: ConfigVendor): FieldSpec[] {
  return TEMPLATE_FIELDS[template].filter((f) => !f.vendor || f.vendor === vendor)
}

// ---------------------------------------------------------------- names from an uploaded config

export interface ConfigNames {
  interfaces: string[]
  zones: string[]
  addresses: string[]
  services: string[]
}

export function configNames(model: ConfigModel | null): ConfigNames {
  if (!model) return { interfaces: [], zones: [], addresses: [], services: [] }
  const zones = [...new Set(model.interfaces.map((i) => i.zone).filter((z): z is string => !!z))].sort()
  return {
    interfaces: model.interfaces.map((i) => i.name).filter((n) => cleanIfName(n) !== null),
    zones,
    addresses: [...model.addresses.keys(), ...model.addressGroups.keys()].filter((n) => cleanObjectName(n, '') !== ''),
    services: [...model.services.keys(), ...model.serviceGroups.keys()],
  }
}

// ---------------------------------------------------------------- generation

class Ctx {
  errors: FieldIssue[] = []
  warnings: FieldIssue[] = []
  review: string[] = []
  vendor: ConfigVendor
  values: Values
  names: ConfigNames | null
  constructor(vendor: ConfigVendor, values: Values, names: ConfigNames | null) {
    this.vendor = vendor
    this.values = values
    this.names = names
  }

  /** The cleaned value of a field, or its <placeholder>. */
  get(spec: FieldSpec): string {
    const raw = (this.values[spec.key] ?? '').trim() || spec.default || ''
    if (raw === '') {
      if (spec.required) this.errors.push({ field: spec.key, code: 'required' })
      return ''
    }
    const result = check(spec.kind, raw, this.vendor)
    if (!result.ok || result.value === null) {
      this.errors.push({ field: spec.key, code: spec.kind === 'name' && raw.length > NAME_MAX[this.vendor] ? 'tooLong' : 'invalid' })
      return `<${spec.key}>`
    }
    if (this.names) {
      const list = spec.kind === 'iface' ? this.names.interfaces : spec.kind === 'zone' ? this.names.zones : null
      if (list && list.length > 0 && !list.includes(result.value)) this.warnings.push({ field: spec.key, code: 'notInConfig' })
    }
    return result.value
  }
}

const field = (template: Template, key: string): FieldSpec => TEMPLATE_FIELDS[template].find((f) => f.key === key)!

const or = (value: string, placeholder: string): string => value || `<${placeholder}>`

function portTag(proto: string, port: string): string {
  return `${proto === 'udp' ? 'udp' : 'tcp'}-${port}`
}

const fortiAddress = (name: string, cidr: Cidr | null, raw: string): string[] => [
  `    edit "${name}"`,
  `        set subnet ${cidr ? `${cidr.ip} ${cidr.mask}` : `<${raw}>`}`,
  '    next',
]

const objName = (prefix: string, value: string): string => `${prefix}${value.replace(/[<>]/g, '').replace(/[/ ]/g, '_')}`

function publish(ctx: Ctx): { apply: string[]; undo: string[] } {
  const g = (key: string) => ctx.get(field('publish', key))
  const name = or(g('name'), 'name')
  const extIface = or(g('extIface'), 'extIface')
  const extIp = or(g('extIp'), 'extIp')
  const proto = or(g('proto'), 'proto')
  const extPort = or(g('extPort'), 'extPort')
  const intIp = or(g('intIp'), 'intIp')
  const intPort = g('intPort') || extPort
  const src = g('src') || 'any'
  const srcCidr = src === 'any' ? null : cleanCidr(src)
  if (ctx.vendor === 'fortios') {
    const intIface = or(g('intIface'), 'intIface')
    const svc = portTag(proto, intPort)
    const srcName = srcCidr ? objName('n-', `${srcCidr.ip}_${srcCidr.bits}`) : 'all'
    const apply = [
      'config firewall vip',
      `    edit "${name}"`,
      `        set extip ${extIp}`,
      `        set mappedip "${intIp}"`,
      `        set extintf "${extIface}"`,
      '        set portforward enable',
      `        set protocol ${proto}`,
      `        set extport ${extPort}`,
      `        set mappedport ${intPort}`,
      '    next',
      'end',
      'config firewall service custom',
      `    edit "${svc}"`,
      `        set ${proto === 'udp' ? 'udp' : 'tcp'}-portrange ${intPort}`,
      '    next',
      'end',
    ]
    if (srcCidr) apply.push('config firewall address', ...fortiAddress(srcName, srcCidr, 'src'), 'end')
    apply.push(
      'config firewall policy',
      '    edit 0',
      `        set name "${name}"`,
      `        set srcintf "${extIface}"`,
      `        set dstintf "${intIface}"`,
      `        set srcaddr "${srcName}"`,
      `        set dstaddr "${name}"`,
      '        set action accept',
      '        set schedule "always"',
      `        set service "${svc}"`,
      '        set logtraffic all',
      '    next',
      'end',
    )
    const undo = [
      'config firewall policy', '    delete <policy-id>', 'end',
      'config firewall vip', `    delete "${name}"`, 'end',
      'config firewall service custom', `    delete "${svc}"`, 'end',
    ]
    if (srcCidr) undo.push('config firewall address', `    delete "${srcName}"`, 'end')
    return { apply, undo }
  }
  const extZone = or(g('extZone'), 'extZone')
  const intZone = or(g('intZone'), 'intZone')
  const svc = portTag(proto, extPort)
  const extObj = `${name}-ext`
  const intObj = `${name}-int`
  const srcName = srcCidr ? objName('n-', `${srcCidr.ip}_${srcCidr.bits}`) : 'any'
  ctx.review.push('panNatService')
  const apply = [
    'configure',
    `set address ${extObj} ip-netmask ${extIp}/32`,
    `set address ${intObj} ip-netmask ${intIp}/32`,
    ...(srcCidr ? [`set address ${srcName} ip-netmask ${srcCidr.ip}/${srcCidr.bits}`] : []),
    `set service ${svc} protocol ${proto} port ${extPort}`,
    `set rulebase nat rules ${name} from ${extZone} to ${extZone} source any destination ${extObj} service ${svc} to-interface ${extIface}`,
    `set rulebase nat rules ${name} destination-translation translated-address ${intObj} translated-port ${intPort}`,
    `set rulebase security rules ${name} from ${extZone} to ${intZone} source ${srcName} destination ${extObj} application any service ${svc} action allow`,
    `set rulebase security rules ${name} log-end yes`,
    'commit',
  ]
  const undo = [
    'configure',
    `delete rulebase security rules ${name}`,
    `delete rulebase nat rules ${name}`,
    `delete service ${svc}`,
    `delete address ${extObj}`,
    `delete address ${intObj}`,
    ...(srcCidr ? [`delete address ${srcName}`] : []),
    'commit',
  ]
  return { apply, undo }
}

const PAN_CIPHER: Record<string, { ike: string; esp: string; auth: string; hash: string }> = {
  'aes256-sha256': { ike: 'aes-256-cbc', esp: 'aes-256-cbc', auth: 'sha256', hash: 'sha256' },
  'aes128-sha256': { ike: 'aes-128-cbc', esp: 'aes-128-cbc', auth: 'sha256', hash: 'sha256' },
  aes256gcm: { ike: 'aes-256-gcm', esp: 'aes-256-gcm', auth: 'none', hash: 'sha384' },
}
const FORTI_CIPHER: Record<string, { p1: string; p2: string }> = {
  'aes256-sha256': { p1: 'aes256-sha256', p2: 'aes256-sha256' },
  'aes128-sha256': { p1: 'aes128-sha256', p2: 'aes128-sha256' },
  aes256gcm: { p1: 'aes256gcm-prfsha384', p2: 'aes256gcm' },
}

function vpn(ctx: Ctx): { apply: string[]; undo: string[] } {
  const g = (key: string) => ctx.get(field('vpn', key))
  const name = or(g('name'), 'name')
  const wan = or(g('wanIface'), 'wanIface')
  const peer = or(g('peerIp'), 'peerIp')
  const localRaw = g('localNets')
  const remoteRaw = g('remoteNets')
  const local = localRaw.startsWith('<') || !localRaw ? [] : localRaw.split(', ').map((c) => cleanCidr(c)!)
  const remote = remoteRaw.startsWith('<') || !remoteRaw ? [] : remoteRaw.split(', ').map((c) => cleanCidr(c)!)
  const cipher = g('cipher') || 'aes256-sha256'
  const dhRaw = g('dh') || '14'
  const dh = (DH_GROUPS as readonly string[]).includes(dhRaw) ? dhRaw : '<dh>'
  if (dh === '<dh>') ctx.errors.push({ field: 'dh', code: 'invalid' })
  const pairs: [Cidr | null, Cidr | null][] = []
  for (const l of local.length ? local : [null]) for (const r of remote.length ? remote : [null]) pairs.push([l, r])
  const net = (c: Cidr | null, what: string) => (c ? `${c.ip} ${c.mask}` : `<${what}>`)
  const cidr = (c: Cidr | null, what: string) => (c ? `${c.ip}/${c.bits}` : `<${what}>`)

  if (ctx.vendor === 'fortios') {
    const lan = or(g('lanIface'), 'lanIface')
    const fc = FORTI_CIPHER[cipher] ?? FORTI_CIPHER['aes256-sha256']
    const localObjs = (local.length ? local : [null]).map((c, i) => (c ? objName('n-', `${c.ip}_${c.bits}`) : `<local-${i}>`))
    const remoteObjs = (remote.length ? remote : [null]).map((c, i) => (c ? objName('n-', `${c.ip}_${c.bits}`) : `<remote-${i}>`))
    const apply = [
      'config vpn ipsec phase1-interface',
      `    edit "${name}"`,
      `        set interface "${wan}"`,
      '        set ike-version 2',
      '        set peertype any',
      '        set net-device disable',
      `        set proposal ${fc.p1}`,
      `        set dhgrp ${dh}`,
      `        set remote-gw ${peer}`,
      '        set psksecret <pre-shared-key>',
      '        set dpd on-idle',
      '    next',
      'end',
      'config vpn ipsec phase2-interface',
    ]
    pairs.forEach(([l, r], i) => {
      apply.push(
        `    edit "${name}-p2-${i + 1}"`,
        `        set phase1name "${name}"`,
        `        set proposal ${fc.p2}`,
        `        set dhgrp ${dh}`,
        `        set src-subnet ${net(l, 'local')}`,
        `        set dst-subnet ${net(r, 'remote')}`,
        '    next',
      )
    })
    apply.push('end', 'config firewall address')
    ;(local.length ? local : []).forEach((c, i) => apply.push(...fortiAddress(localObjs[i], c, 'local')))
    ;(remote.length ? remote : []).forEach((c, i) => apply.push(...fortiAddress(remoteObjs[i], c, 'remote')))
    apply.push('end', 'config router static')
    for (const r of remote.length ? remote : [null]) {
      apply.push('    edit 0', `        set dst ${net(r, 'remote')}`, `        set device "${name}"`, '    next')
    }
    apply.push('end', 'config firewall policy')
    const quoted = (list: string[]) => list.map((n) => `"${n}"`).join(' ')
    apply.push(
      '    edit 0', `        set name "${name}-out"`, `        set srcintf "${lan}"`, `        set dstintf "${name}"`,
      `        set srcaddr ${quoted(localObjs)}`, `        set dstaddr ${quoted(remoteObjs)}`,
      '        set action accept', '        set schedule "always"', '        set service "ALL"', '        set logtraffic all', '    next',
      '    edit 0', `        set name "${name}-in"`, `        set srcintf "${name}"`, `        set dstintf "${lan}"`,
      `        set srcaddr ${quoted(remoteObjs)}`, `        set dstaddr ${quoted(localObjs)}`,
      '        set action accept', '        set schedule "always"', '        set service "ALL"', '        set logtraffic all', '    next',
      'end',
    )
    const undo = [
      'config firewall policy', '    delete <policy-id-out>', '    delete <policy-id-in>', 'end',
      'config router static', '    delete <route-id>', 'end',
      'config vpn ipsec phase2-interface', ...pairs.map((_, i) => `    delete "${name}-p2-${i + 1}"`), 'end',
      'config vpn ipsec phase1-interface', `    delete "${name}"`, 'end',
    ]
    return { apply, undo }
  }

  const tid = g('tunnelId') || '1'
  const tunnel = `tunnel.${tid}`
  const vr = g('vr') || 'default'
  const lanZone = or(g('lanZone'), 'lanZone')
  const vpnZone = g('vpnZone') || 'vpn'
  const pc = PAN_CIPHER[cipher] ?? PAN_CIPHER['aes256-sha256']
  const apply = [
    'configure',
    `set network interface tunnel units ${tunnel}`,
    `set zone ${vpnZone} network layer3 ${tunnel}`,
    `set network virtual-router ${vr} interface ${tunnel}`,
    `set network ike crypto-profiles ike-crypto-profiles ${name}-ike encryption ${pc.ike} hash ${pc.hash} dh-group group${dh} lifetime hours 8`,
    `set network ike crypto-profiles ipsec-crypto-profiles ${name}-ipsec esp encryption ${pc.esp} authentication ${pc.auth} dh-group group${dh} lifetime hours 1`,
    `set network ike gateway ${name}-gw protocol version ikev2`,
    `set network ike gateway ${name}-gw protocol ikev2 ike-crypto-profile ${name}-ike dpd enable yes`,
    `set network ike gateway ${name}-gw authentication pre-shared-key key <pre-shared-key>`,
    `set network ike gateway ${name}-gw local-address interface ${wan}`,
    `set network ike gateway ${name}-gw peer-address ip ${peer}`,
    `set network tunnel ipsec ${name} auto-key ike-gateway ${name}-gw`,
    `set network tunnel ipsec ${name} auto-key ipsec-crypto-profile ${name}-ipsec`,
    `set network tunnel ipsec ${name} tunnel-interface ${tunnel}`,
  ]
  pairs.forEach(([l, r], i) => {
    apply.push(`set network tunnel ipsec ${name} auto-key proxy-id pid-${i + 1} local ${cidr(l, 'local')} remote ${cidr(r, 'remote')} protocol any`)
  })
  ;(remote.length ? remote : [null]).forEach((r, i) => {
    apply.push(`set network virtual-router ${vr} routing-table ip static-route ${name}-${i + 1} destination ${cidr(r, 'remote')} interface ${tunnel}`)
  })
  const members = (list: (Cidr | null)[], what: string) =>
    `[ ${(list.length ? list : [null]).map((c) => cidr(c, what)).join(' ')} ]`
  apply.push(
    `set rulebase security rules ${name}-out from ${lanZone} to ${vpnZone} source ${members(local, 'local')} destination ${members(remote, 'remote')} application any service any action allow`,
    `set rulebase security rules ${name}-in from ${vpnZone} to ${lanZone} source ${members(remote, 'remote')} destination ${members(local, 'local')} application any service any action allow`,
    'commit',
  )
  const undo = [
    'configure',
    `delete rulebase security rules ${name}-out`,
    `delete rulebase security rules ${name}-in`,
    ...(remote.length ? remote : [null]).map((_, i) => `delete network virtual-router ${vr} routing-table ip static-route ${name}-${i + 1}`),
    `delete network tunnel ipsec ${name}`,
    `delete network ike gateway ${name}-gw`,
    `delete network ike crypto-profiles ipsec-crypto-profiles ${name}-ipsec`,
    `delete network ike crypto-profiles ike-crypto-profiles ${name}-ike`,
    `delete network interface tunnel units ${tunnel}`,
    'commit',
  ]
  return { apply, undo }
}

function rule(ctx: Ctx): { apply: string[]; undo: string[] } {
  const g = (key: string) => ctx.get(field('rule', key))
  const name = or(g('name'), 'name')
  const src = g('src') || 'any'
  const dst = g('dst') || 'any'
  const proto = g('proto') || 'tcp'
  const port = g('port')
  const action = g('action') || 'accept'
  if (proto !== 'any' && !port) ctx.errors.push({ field: 'port', code: 'required' })
  const portValue = port || '<port>'
  const srcC = src === 'any' ? null : cleanCidr(src)
  const dstC = dst === 'any' ? null : cleanCidr(dst)
  if (ctx.vendor === 'fortios') {
    const from = or(g('fromIface'), 'fromIface')
    const to = or(g('toIface'), 'toIface')
    const srcName = srcC ? objName('n-', `${srcC.ip}_${srcC.bits}`) : 'all'
    const dstName = dstC ? objName('n-', `${dstC.ip}_${dstC.bits}`) : 'all'
    const svc = proto === 'any' ? 'ALL' : portTag(proto, portValue)
    const apply: string[] = []
    if (srcC || dstC) {
      apply.push('config firewall address')
      if (srcC) apply.push(...fortiAddress(srcName, srcC, 'src'))
      if (dstC && dstName !== srcName) apply.push(...fortiAddress(dstName, dstC, 'dst'))
      apply.push('end')
    }
    if (proto !== 'any') {
      apply.push('config firewall service custom', `    edit "${svc}"`, `        set ${proto}-portrange ${portValue}`, '    next', 'end')
    }
    apply.push(
      'config firewall policy', '    edit 0', `        set name "${name}"`, `        set srcintf "${from}"`, `        set dstintf "${to}"`,
      `        set srcaddr "${srcName}"`, `        set dstaddr "${dstName}"`, `        set action ${action}`,
      '        set schedule "always"', `        set service "${svc}"`, '        set logtraffic all', '    next', 'end',
    )
    ctx.review.push('fortiPolicyOrder')
    return { apply, undo: ['config firewall policy', '    delete <policy-id>', 'end'] }
  }
  const from = or(g('fromZone'), 'fromZone')
  const to = or(g('toZone'), 'toZone')
  const srcName = srcC ? objName('n-', `${srcC.ip}_${srcC.bits}`) : 'any'
  const dstName = dstC ? objName('n-', `${dstC.ip}_${dstC.bits}`) : 'any'
  const svc = proto === 'any' ? 'any' : portTag(proto, portValue)
  const apply = ['configure']
  if (srcC) apply.push(`set address ${srcName} ip-netmask ${srcC.ip}/${srcC.bits}`)
  if (dstC && dstName !== srcName) apply.push(`set address ${dstName} ip-netmask ${dstC.ip}/${dstC.bits}`)
  if (proto !== 'any') apply.push(`set service ${svc} protocol ${proto} port ${portValue}`)
  apply.push(
    `set rulebase security rules ${name} from ${from} to ${to} source ${srcName} destination ${dstName} application any service ${svc} action ${action === 'accept' ? 'allow' : 'deny'}`,
    `set rulebase security rules ${name} log-end yes`,
    'commit',
  )
  ctx.review.push('panRuleOrder')
  return { apply, undo: ['configure', `delete rulebase security rules ${name}`, 'commit'] }
}

/** PAN-OS interface path: ethernet1/1 or a subinterface ethernet1/1.10. */
function panIfacePath(iface: string): string {
  const sub = iface.match(/^(ethernet\d+\/\d+)\.(\d+)$/)
  if (sub) return `network interface ethernet ${sub[1]} layer3 units ${iface}`
  if (/^ethernet\d+\/\d+$/.test(iface)) return `network interface ethernet ${iface} layer3`
  if (/^ae\d+$/.test(iface)) return `network interface aggregate-ethernet ${iface} layer3`
  return `network interface ethernet ${iface} layer3`
}

function mss(ctx: Ctx): { apply: string[]; undo: string[] } {
  const iface = or(ctx.get(field('mss', 'iface')), 'iface')
  const value = ctx.get(field('mss', 'mss')) || '1360'
  if (ctx.vendor === 'fortios') {
    return {
      apply: ['config system interface', `    edit "${iface}"`, `        set tcp-mss ${value}`, '    next', 'end'],
      undo: ['config system interface', `    edit "${iface}"`, '        unset tcp-mss', '    next', 'end'],
    }
  }
  // PAN-OS takes the bytes to subtract from the interface MTU (1500 assumed).
  const adjustment = /^\d+$/.test(value) ? String(1500 - Number(value)) : '<adjustment>'
  ctx.review.push('panMssMtu')
  const path = panIfacePath(iface)
  return {
    apply: ['configure', `set ${path} adjust-tcp-mss enable yes ipv4-mss-adjustment ${adjustment}`, 'commit'],
    undo: ['configure', `set ${path} adjust-tcp-mss enable no`, 'commit'],
  }
}

function dhcpRelay(ctx: Ctx): { apply: string[]; undo: string[] } {
  const iface = or(ctx.get(field('dhcpRelay', 'iface')), 'iface')
  const raw = ctx.get(field('dhcpRelay', 'servers'))
  const servers = raw && !raw.startsWith('<') ? raw.split(', ') : ['<dhcp-server>']
  if (ctx.vendor === 'fortios') {
    return {
      apply: ['config system interface', `    edit "${iface}"`, '        set dhcp-relay-service enable',
        `        set dhcp-relay-ip ${servers.map((s) => `"${s}"`).join(' ')}`, '    next', 'end'],
      undo: ['config system interface', `    edit "${iface}"`, '        set dhcp-relay-service disable', '    next', 'end'],
    }
  }
  ctx.review.push('panDhcpRelay')
  return {
    apply: ['configure', `set network dhcp interface ${iface} relay ip enabled yes`,
      `set network dhcp interface ${iface} relay ip server [ ${servers.join(' ')} ]`, 'commit'],
    undo: ['configure', `delete network dhcp interface ${iface}`, 'commit'],
  }
}

function vlan(ctx: Ctx): { apply: string[]; undo: string[] } {
  const g = (key: string) => ctx.get(field('vlan', key))
  const parent = or(g('parent'), 'parent')
  const id = or(g('vlanId'), 'vlanId')
  const ipRaw = g('ip')
  const ip = ipRaw && !ipRaw.startsWith('<') ? hostCidr(ipRaw) : null
  if (ctx.vendor === 'fortios') {
    const name = or(g('name'), 'name')
    if (name.length > 15 && !name.startsWith('<')) ctx.errors.push({ field: 'name', code: 'tooLong' })
    return {
      apply: [
        'config system interface', `    edit "${name}"`, '        set vdom "root"',
        `        set ip ${ip ? `${ip.ip} ${ip.mask}` : '<ip>'}`, '        set allowaccess ping',
        `        set interface "${parent}"`, `        set vlanid ${id}`, '    next', 'end',
      ],
      undo: ['config system interface', `    delete "${name}"`, 'end'],
    }
  }
  const sub = `${parent}.${id}`
  const zone = or(g('zone'), 'zone')
  const vr = g('vr') || 'default'
  const base = /^ae\d+$/.test(parent) ? `network interface aggregate-ethernet ${parent}` : `network interface ethernet ${parent}`
  return {
    apply: [
      'configure',
      `set ${base} layer3 units ${sub} tag ${id}`,
      `set ${base} layer3 units ${sub} ip ${ip ? `${ip.ip}/${ip.bits}` : '<ip>'}`,
      `set zone ${zone} network layer3 ${sub}`,
      `set network virtual-router ${vr} interface ${sub}`,
      'commit',
    ],
    undo: [
      'configure',
      `delete network virtual-router ${vr} interface ${sub}`,
      `delete zone ${zone} network layer3 ${sub}`,
      `delete ${base} layer3 units ${sub}`,
      'commit',
    ],
  }
}

const BUILDERS: Record<Template, (ctx: Ctx) => { apply: string[]; undo: string[] }> = {
  publish, vpn, rule, mss, dhcpRelay, vlan,
}

/** Commands for a template; never throws. */
export function generate(template: Template, vendor: ConfigVendor, values: Values, model: ConfigModel | null = null): GenResult {
  const names = model && model.vendor === vendor ? configNames(model) : null
  const ctx = new Ctx(vendor, values, names)
  const { apply, undo } = BUILDERS[template](ctx)
  // A name that already exists in the uploaded config would modify it instead of creating it.
  const name = (values['name'] ?? '').trim()
  if (names && name && (names.addresses.includes(name) || names.addresses.includes(`${name}-ext`))) {
    ctx.warnings.push({ field: 'name', code: 'exists' })
  }
  const unknown = [...checkSyntax(vendor, apply), ...checkSyntax(vendor, undo)]
  const dedupe = (list: FieldIssue[]) => list.filter((item, i) => list.findIndex((o) => o.field === item.field && o.code === item.code) === i)
  return { apply, undo, errors: dedupe(ctx.errors), warnings: dedupe(ctx.warnings), review: [...new Set(ctx.review)], unknown }
}

// ---------------------------------------------------------------- grammar

// FortiOS: the "set"/"unset" keys each table accepts in these templates.
const FORTI_KEYS: Record<string, string[]> = {
  'firewall vip': ['extip', 'mappedip', 'extintf', 'portforward', 'protocol', 'extport', 'mappedport'],
  'firewall service custom': ['tcp-portrange', 'udp-portrange'],
  'firewall address': ['subnet'],
  'firewall policy': ['name', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'action', 'schedule', 'service', 'logtraffic'],
  'vpn ipsec phase1-interface': ['interface', 'ike-version', 'peertype', 'net-device', 'proposal', 'dhgrp', 'remote-gw', 'psksecret', 'dpd'],
  'vpn ipsec phase2-interface': ['phase1name', 'proposal', 'dhgrp', 'src-subnet', 'dst-subnet'],
  'router static': ['dst', 'device'],
  'system interface': ['tcp-mss', 'dhcp-relay-service', 'dhcp-relay-ip', 'vdom', 'ip', 'allowaccess', 'interface', 'vlanid'],
}

const PLACE = '(?:<[\\w-]+>)'
const NAME = `(?:(?:[A-Za-z0-9]|${PLACE})(?:[\\w./:-]|${PLACE})*)`
const IP = `(?:\\d{1,3}(?:\\.\\d{1,3}){3}|${PLACE})`
const CIDR = `(?:(?:\\d{1,3}(?:\\.\\d{1,3}){3}|${PLACE})/\\d{1,2}|${PLACE})`

// PAN-OS: every configure-mode line these templates write.
const PAN_LINES: RegExp[] = [
  /^configure$/, /^commit$/,
  new RegExp(`^set address ${NAME} ip-netmask ${CIDR}$`),
  new RegExp(`^set service ${NAME} protocol (tcp|udp|${PLACE}) port (\\d{1,5}|${PLACE})$`),
  new RegExp(`^set rulebase nat rules ${NAME} from ${NAME} to ${NAME} source any destination ${NAME} service ${NAME} to-interface ${NAME}$`),
  new RegExp(`^set rulebase nat rules ${NAME} destination-translation translated-address ${NAME} translated-port (\\d{1,5}|${PLACE})$`),
  new RegExp(`^set rulebase security rules ${NAME} from ${NAME} to ${NAME} source (${NAME}|\\[ [^\\]]+ \\]) destination (${NAME}|\\[ [^\\]]+ \\]) application any service ${NAME} action (allow|deny)$`),
  new RegExp(`^set rulebase security rules ${NAME} log-end yes$`),
  new RegExp(`^set network interface tunnel units tunnel\\.(\\d+|${PLACE})$`),
  new RegExp(`^set zone ${NAME} network layer3 ${NAME}$`),
  new RegExp(`^set network virtual-router ${NAME} interface ${NAME}$`),
  new RegExp(`^set network ike crypto-profiles ike-crypto-profiles ${NAME} encryption [\\w-]+ hash \\w+ dh-group group(\\d+|${PLACE}) lifetime hours \\d+$`),
  new RegExp(`^set network ike crypto-profiles ipsec-crypto-profiles ${NAME} esp encryption [\\w-]+ authentication \\w+ dh-group group(\\d+|${PLACE}) lifetime hours \\d+$`),
  new RegExp(`^set network ike gateway ${NAME} protocol version ikev2$`),
  new RegExp(`^set network ike gateway ${NAME} protocol ikev2 ike-crypto-profile ${NAME} dpd enable yes$`),
  new RegExp(`^set network ike gateway ${NAME} authentication pre-shared-key key <pre-shared-key>$`),
  new RegExp(`^set network ike gateway ${NAME} local-address interface ${NAME}$`),
  new RegExp(`^set network ike gateway ${NAME} peer-address ip ${IP}$`),
  new RegExp(`^set network tunnel ipsec ${NAME} auto-key (ike-gateway|ipsec-crypto-profile) ${NAME}$`),
  new RegExp(`^set network tunnel ipsec ${NAME} tunnel-interface tunnel\\.(\\d+|${PLACE})$`),
  new RegExp(`^set network tunnel ipsec ${NAME} auto-key proxy-id pid-\\d+ local ${CIDR} remote ${CIDR} protocol any$`),
  new RegExp(`^set network virtual-router ${NAME} routing-table ip static-route ${NAME} destination ${CIDR} interface ${NAME}$`),
  new RegExp(`^set network interface (ethernet|aggregate-ethernet) ${NAME} layer3( units ${NAME})? adjust-tcp-mss enable (yes ipv4-mss-adjustment (\\d+|${PLACE})|no)$`),
  new RegExp(`^set network dhcp interface ${NAME} relay ip enabled yes$`),
  new RegExp(`^set network dhcp interface ${NAME} relay ip server \\[ (${IP} ?)+\\]$`),
  new RegExp(`^set network interface (ethernet|aggregate-ethernet) ${NAME} layer3 units ${NAME} (tag (\\d+|${PLACE})|ip ${CIDR})$`),
  new RegExp(`^delete (rulebase (security|nat) rules|service|address|network tunnel ipsec|network ike gateway|network ike crypto-profiles (ike|ipsec)-crypto-profiles|network interface tunnel units|network dhcp interface) ${NAME}$`),
  new RegExp(`^delete network virtual-router ${NAME} (routing-table ip static-route|interface) ${NAME}$`),
  new RegExp(`^delete zone ${NAME} network layer3 ${NAME}$`),
  new RegExp(`^delete network interface (ethernet|aggregate-ethernet) ${NAME} layer3 units ${NAME}$`),
]

/** Lines the grammar does not recognise (empty when everything is known). */
export function checkSyntax(vendor: ConfigVendor, lines: string[]): string[] {
  if (vendor === 'panos') return lines.filter((line) => !PAN_LINES.some((re) => re.test(line)))
  const bad: string[] = []
  const stack: string[] = []
  let inEdit = false
  for (const line of lines) {
    const text = line.trim()
    const config = text.match(/^config (.+)$/)
    if (config) {
      // Nested tables (ssl-exempt...) are not written by these templates.
      if (stack.length > 0 && !inEdit) bad.push(line)
      stack.push(config[1])
      inEdit = false
      continue
    }
    if (text === 'end') {
      if (stack.length === 0 || inEdit) bad.push(line)
      stack.pop()
      continue
    }
    const table = stack[stack.length - 1]
    if (/^edit ("[^"]+"|\d+)$/.test(text) && table && !inEdit) {
      inEdit = true
      continue
    }
    if (text === 'next' && inEdit) {
      inEdit = false
      continue
    }
    if (/^delete ("[^"]+"|<[\w-]+>)$/.test(text) && table && !inEdit) continue
    const set = text.match(/^(set|unset) ([\w-]+)(?: (.+))?$/)
    if (set && inEdit && table && (FORTI_KEYS[table] ?? []).includes(set[2]) && (set[1] === 'unset' || set[3] !== undefined)) {
      const value = set[3] ?? ''
      if ((value.match(/"/g) ?? []).length % 2 === 0 && !/[;`$\\]/.test(value)) continue
    }
    bad.push(line)
  }
  if (stack.length > 0 || inEdit) bad.push('<unclosed config block>')
  return bad
}
