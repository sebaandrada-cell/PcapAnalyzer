// Free text ("publish 10.0.0.5 tcp 443 on wan1") into the generator's form.
// The local reader below uses keywords and patterns only; the optional AI
// reader (POST /config-intent) does the same job better. Either way the result
// only fills the form: every value still goes through configGen's validation,
// and the technician sees and edits the form before anything is generated.
// Pure module: `node --test src/configGen.test.ts`.
import { TEMPLATES, TEMPLATE_FIELDS, type Template, type Values } from './configGen.ts'

export interface Intent {
  template: Template | null
  values: Values
}

const KEYWORDS: [Template, RegExp][] = [
  ['vpn', /\b(vpn|ipsec|t[uú]nel|tunnel|site[- ]to[- ]site|sede)\b/i],
  ['vlan', /\bvlan\b/i],
  ['dhcpRelay', /\b(dhcp[- ]?relay|relay|ip[- ]helper)\b/i],
  ['mss', /\bmss\b/i],
  ['publish', /\b(publica\w*|publish\w*|port[- ]?forward\w*|vip|nat de destino|destination nat|exponer|expose)\b/i],
  ['rule', /\b(regla|rule|permit\w*|allow\w*|deja\w* pasar|bloque\w*|deny|deneg\w*)\b/i],
]

const IP_RE = /\b(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?\b/g
const IFACE_RE = /\b(port\d+|wan\d*|lan\d*|internal\d*|dmz\d*|ethernet\d+\/\d+(?:\.\d+)?|ae\d+|x\d+|mgmt)\b/gi

function ports(text: string): string[] {
  const out: string[] = []
  for (const m of text.matchAll(/\b(?:puerto|port|tcp|udp)[\s/:]*(\d{1,5})\b/gi)) out.push(m[1])
  for (const m of text.matchAll(/:(\d{1,5})\b/g)) out.push(m[1])
  return out
}

const isPrivate = (ip: string): boolean => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)

/** Keyword reading of a request. Unknown parts stay empty for the form. */
export function readRequest(text: string): Intent {
  const input = text.slice(0, 2000)
  const template = KEYWORDS.find(([, re]) => re.test(input))?.[0] ?? null
  const values: Values = {}
  if (!template) return { template, values }
  const addresses = [...input.matchAll(IP_RE)].map((m) => ({ ip: m[1], bits: m[2] }))
  const hosts = addresses.filter((a) => a.bits === undefined).map((a) => a.ip)
  const nets = addresses.filter((a) => a.bits !== undefined).map((a) => `${a.ip}/${a.bits}`)
  const ifaces = [...new Set([...input.matchAll(IFACE_RE)].map((m) => m[1]))]
  const portList = ports(input)
  const proto = /\budp\b/i.test(input) ? 'udp' : 'tcp'
  switch (template) {
    case 'publish': {
      const publicIp = hosts.find((ip) => !isPrivate(ip))
      const privateIp = hosts.find((ip) => isPrivate(ip))
      if (publicIp) values.extIp = publicIp
      if (privateIp) values.intIp = privateIp
      values.proto = proto
      if (portList[0]) values.extPort = portList[0]
      if (portList[1]) values.intPort = portList[1]
      const wan = ifaces.find((i) => /^(wan|ethernet1\/1$|port1$)/i.test(i)) ?? ifaces[0]
      if (wan) values.extIface = wan
      const lan = ifaces.find((i) => i !== wan)
      if (lan) values.intIface = lan
      if (privateIp && portList[0]) values.name = `pub-${privateIp.replace(/\./g, '-')}-${portList[1] ?? portList[0]}`
      break
    }
    case 'vpn': {
      const peer = hosts.find((ip) => !isPrivate(ip)) ?? hosts[0]
      if (peer) values.peerIp = peer
      if (nets[0]) values.localNets = nets[0]
      if (nets.length > 1) values.remoteNets = nets.slice(1).join(', ')
      if (ifaces[0]) values.wanIface = ifaces[0]
      if (ifaces[1]) values.lanIface = ifaces[1]
      const name = input.match(/\b(?:con|to|with|hacia)\s+(?:la\s+)?(?:sede\s+(?:de\s+)?)?([A-Za-z][\w-]{1,20})/i)
      if (name && !/^(la|el|the|sede)$/i.test(name[1])) values.name = `vpn-${name[1].toLowerCase()}`
      break
    }
    case 'rule': {
      const [src, dst] = [...nets, ...hosts]
      if (src) values.src = src
      if (dst) values.dst = dst
      values.proto = /\bany\b|\btodo\b|\bcualquier/i.test(input) && portList.length === 0 ? 'any' : proto
      if (portList[0]) values.port = portList[0]
      values.action = /\b(bloque\w*|deny|deneg\w*|block\w*)\b/i.test(input) ? 'deny' : 'accept'
      if (ifaces[0]) values.fromIface = ifaces[0]
      if (ifaces[1]) values.toIface = ifaces[1]
      break
    }
    case 'mss': {
      const value = input.match(/\bmss\D{0,10}(\d{3,4})\b/i)
      if (value) values.mss = value[1]
      if (ifaces[0]) values.iface = ifaces[0]
      break
    }
    case 'dhcpRelay': {
      if (hosts.length) values.servers = hosts.join(', ')
      if (ifaces[0]) values.iface = ifaces[0]
      break
    }
    case 'vlan': {
      const id = input.match(/\bvlan\s*(?:id\s*)?(\d{1,4})\b/i)
      if (id) {
        values.vlanId = id[1]
        values.name = `vlan${id[1]}`
      }
      const gw = addresses.find((a) => a.bits !== undefined)
      if (gw) values.ip = `${gw.ip}/${gw.bits}`
      if (ifaces[0]) values.parent = ifaces[0]
      break
    }
  }
  return { template, values }
}

/** Keep only known templates and known fields of an AI answer (strings, bounded). */
export function cleanIntent(raw: unknown): Intent {
  const data = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
  const template = (TEMPLATES as readonly string[]).includes(String(data.template)) ? (data.template as Template) : null
  const values: Values = {}
  if (template && data.values && typeof data.values === 'object') {
    const allowed = new Set(TEMPLATE_FIELDS[template].map((f) => f.key))
    for (const [key, value] of Object.entries(data.values as Record<string, unknown>)) {
      if (allowed.has(key) && typeof value === 'string' && value.length <= 200) values[key] = value.trim()
    }
  }
  return { template, values }
}
