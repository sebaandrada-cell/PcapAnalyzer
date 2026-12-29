import { useEffect, useMemo, useState } from 'react'
import type { AnalysisResult } from '../api'
import { formatBytes } from '../format'
import { buildNetworkMap, type MapPeer } from '../networkMap'
import { useSettings } from '../settings'

interface Props {
  result: AnalysisResult
}

const ROW = 46
const SWITCH_X = 300
const GATEWAY_X = 480
const WIDE = { width: 900, hostX: 110, peerX: 700, bend: 110 }
// On a phone the wide drawing leaves the peers, the part that matters, out of
// sight to the right. Only when nothing stands between the host and its peers.
const NARROW = { width: 360, hostX: 74, peerX: 196, bend: 30 }
const NARROW_QUERY = '(max-width: 640px)'

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(() => window.matchMedia(NARROW_QUERY).matches)
  useEffect(() => {
    const query = window.matchMedia(NARROW_QUERY)
    const onChange = () => setNarrow(query.matches)
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  }, [])
  return narrow
}

const short = (text: string, max = 26) => (text.length > max ? `${text.slice(0, max - 1)}…` : text)

/** Drawing of the capture's surroundings, with the worst finding on each link. */
export default function NetworkMapCard({ result }: Props) {
  const { t, lang } = useSettings()
  const map = useMemo(() => buildNetworkMap(result), [result])
  const narrow = useNarrow()
  const [focus, setFocus] = useState<string | null>(null)
  if (!map || map.peers.length === 0) return null

  const internal = map.peers.filter((p) => p.internal)
  const external = map.peers.filter((p) => !p.internal)
  // Internal peers first (they hang from the LAN), external ones below (behind the gateway).
  const ordered = [...internal, ...external]
  const compact = narrow && !map.switchPort && !(map.gateway && external.length > 0)
  const { width: W, hostX: HOST_X, peerX: PEER_X, bend } = compact ? NARROW : WIDE
  const height = Math.max(ordered.length * ROW + 50, 190)
  const midY = height / 2
  const peerY = (index: number) => 40 + index * ROW
  const lanX = map.switchPort ? SWITCH_X : HOST_X
  const gwY = external.length
    ? (peerY(internal.length) + peerY(ordered.length - 1)) / 2
    : midY

  const linkClass = (peer: MapPeer) =>
    `map-link${peer.severity ? ` sev-${peer.severity}` : ''}${focus === peer.ip ? ' focus' : ''}`
  const peerTitle = (peer: MapPeer) => {
    const parts = [`${peer.ip}${peer.name ? ` (${peer.name})` : ''}`,
      t('map.traffic', { bytes: formatBytes(peer.bytes), count: peer.conversations })]
    for (const issue of peer.issues.slice(0, 4)) parts.push(`• ${(lang === 'en' && issue.title_en) || issue.title}`)
    return parts.join('\n')
  }

  return (
    <section className="card map-card" aria-labelledby="map-title">
      <h2 id="map-title" className="card-title">{t('map.title')}</h2>
      <p className="card-sub">{t('map.intro')}</p>
      <div className="map-scroll">
        <svg className={`map-svg${compact ? ' compact' : ''}`} viewBox={`0 0 ${W} ${height}`} role="img" aria-label={t('map.aria', { count: map.peers.length })}>
          {/* host → switch → gateway backbone */}
          {map.switchPort && <line className="map-link" x1={HOST_X} y1={midY} x2={SWITCH_X} y2={midY} />}
          {map.gateway && external.length > 0 && (
            <path className="map-link" d={`M${lanX},${midY} C${lanX + 90},${midY} ${GATEWAY_X - 90},${gwY} ${GATEWAY_X},${gwY}`} />
          )}
          {ordered.map((peer, index) => {
            const y = peerY(index)
            const fromX = !peer.internal && map.gateway ? GATEWAY_X : lanX
            const fromY = !peer.internal && map.gateway ? gwY : midY
            return (
              <g key={peer.ip} onMouseEnter={() => setFocus(peer.ip)} onMouseLeave={() => setFocus(null)}>
                <path className={linkClass(peer)}
                  d={`M${fromX},${fromY} C${fromX + bend},${fromY} ${PEER_X - bend},${y} ${PEER_X - 8},${y}`} />
                <circle className={`map-node peer${peer.severity ? ` sev-${peer.severity}` : ''}`} cx={PEER_X} cy={y} r={7} />
                <text className="map-label" x={PEER_X + 14} y={y - 2}>{short(peer.name ?? peer.ip)}</text>
                <text className="map-sub" x={PEER_X + 14} y={y + 12}>
                  {peer.name ? `${peer.ip} · ` : ''}{formatBytes(peer.bytes)}
                  {peer.issues.length > 0 ? ` · ${t('map.issues', { count: peer.issues.length })}` : ''}
                </text>
                <title>{peerTitle(peer)}</title>
              </g>
            )
          })}
          <g>
            <rect className="map-node host" x={HOST_X - 70} y={midY - 22} width={140} height={44} rx={8} />
            <text className="map-label center" x={HOST_X} y={midY - 3} textAnchor="middle">{short(map.hostName ?? map.host, 18)}</text>
            <text className="map-sub" x={HOST_X} y={midY + 13} textAnchor="middle">{t('map.captured')}</text>
          </g>
          {map.switchPort && (
            <g>
              <rect className="map-node switch" x={SWITCH_X - 60} y={midY - 22} width={120} height={44} rx={6} />
              <text className="map-label center" x={SWITCH_X} y={midY - 3} textAnchor="middle">{short(map.switchPort.name || t('map.switch'), 16)}</text>
              <text className="map-sub" x={SWITCH_X} y={midY + 13} textAnchor="middle">
                {short(`${map.switchPort.port}${map.switchPort.vlan !== null ? ` · VLAN ${map.switchPort.vlan}` : ''}`, 22)}
              </text>
            </g>
          )}
          {map.gateway && external.length > 0 && (
            <g>
              <rect className="map-node gateway" x={GATEWAY_X - 60} y={gwY - 22} width={120} height={44} rx={22} />
              <text className="map-label center" x={GATEWAY_X} y={gwY - 3} textAnchor="middle">{t('map.gateway')}</text>
              <text className="map-sub" x={GATEWAY_X} y={gwY + 13} textAnchor="middle">{map.gateway.ip}</text>
            </g>
          )}
        </svg>
      </div>
      <p className="case-meta">
        <span className="map-key sev-critical" /> {t('map.keyCritical')}{' '}
        <span className="map-key sev-warning" /> {t('map.keyWarning')}{' '}
        <span className="map-key" /> {t('map.keyOk')}
        {map.hiddenPeers > 0 && <> · {t('map.hidden', { count: map.hiddenPeers })}</>}
        {!map.gateway && <> · {t('map.noGateway')}</>}
      </p>
    </section>
  )
}
