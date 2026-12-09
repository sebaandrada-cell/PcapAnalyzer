import type { NetworkLocation as Location } from '../api'
import { useSettings } from '../settings'

// "Where is this plugged in?": switch, port and VLAN announced by LLDP/CDP, the
// probable gateway and what DHCP hands out. Every string comes from the
// capture and is rendered as text only.
export default function NetworkLocation({ location }: { location?: Location }) {
  const { t } = useSettings()
  if (!location) return null
  const { neighbors, gateway, dhcp_routers: routers, dhcp_dns_servers: dns } = location
  if (neighbors.length === 0 && !gateway && routers.length === 0 && dns.length === 0) return null

  const gatewayMismatch =
    gateway && gateway.ip && routers.length > 0 && !routers.includes(gateway.ip) ? routers.join(', ') : null

  return (
    <div className="card net-location" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('netLocation.title')}</h2>

      {neighbors.length === 0 ? (
        <p className="net-location-note">{t('netLocation.noNeighbors')}</p>
      ) : (
        <>
          <ul className="net-location-list">
            {neighbors.map((n, i) => (
              <li key={`${n.protocol}-${n.source_mac}-${n.port}-${i}`}>
                <div className="net-location-main">
                  {t('netLocation.portOf', {
                    port: n.port || '?',
                    device: n.name || n.source_mac || '?',
                  })}
                </div>
                <div className="net-location-facts">
                  {n.vlan != null && <span className="badge">{t('netLocation.vlan', { vlan: n.vlan })}</span>}
                  {n.port_description && (
                    <span>{t('netLocation.portDescription', { text: n.port_description })}</span>
                  )}
                  {n.platform && <span>{n.platform}</span>}
                  {n.mgmt_ip && (
                    <span>
                      {t('netLocation.mgmt')} <span className="mono">{n.mgmt_ip}</span>
                    </span>
                  )}
                  <span className="net-location-muted">
                    {n.protocol.toUpperCase()} · {n.packets === 1 ? t('netLocation.announcementsOne') : t('netLocation.announcements', { n: n.packets })}
                  </span>
                </div>
              </li>
            ))}
          </ul>
          {neighbors.length > 1 && (
            <p className="net-location-note">{t('netLocation.several', { n: neighbors.length })}</p>
          )}
        </>
      )}

      {gateway && (
        <div className="net-location-row">
          <strong>{t('netLocation.gateway')}</strong>{' '}
          <span className="mono">{gateway.ip || gateway.mac}</span>
          {gateway.ip && <span className="mono net-location-muted"> ({gateway.mac})</span>}
          <span className="net-location-muted">
            {' · '}
            {t('netLocation.gatewayShare', { pct: Math.round(gateway.share_pct) })}
          </span>
          {gateway.matches_dhcp && <span className="badge ok">{t('netLocation.matchesDhcp')}</span>}
          {gatewayMismatch && (
            <div className="net-location-warn">{t('netLocation.mismatch', { routers: gatewayMismatch })}</div>
          )}
        </div>
      )}

      {(routers.length > 0 || dns.length > 0) && (
        <div className="net-location-row">
          <strong>{t('netLocation.dhcp')}</strong>{' '}
          {routers.length > 0 && (
            <span>
              {t('netLocation.router')} <span className="mono">{routers.join(', ')}</span>
            </span>
          )}
          {routers.length > 0 && dns.length > 0 && ' · '}
          {dns.length > 0 && (
            <span>
              {t('netLocation.dns')} <span className="mono">{dns.join(', ')}</span>
            </span>
          )}
        </div>
      )}
    </div>
  )
}
