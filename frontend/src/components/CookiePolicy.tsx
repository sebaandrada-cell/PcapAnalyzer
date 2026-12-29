import { CONTACT_ENABLED, PUBLIC_SITE } from '../contactConfig'
import { DEMO_ONLY } from '../demo'
import { useSettings } from '../settings'

// Short storage policy (informational; no consent needed, LSSI art. 22.2).
// Reached through the `#cookies` fragment so it works before signing in.
export default function CookiePolicy() {
  const { t } = useSettings()
  const all: { key: string; purpose: string; duration: string; demo: boolean }[] = [
    { key: 'pcap.lang', purpose: t('cookies.lang'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.theme', purpose: t('cookies.theme'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.style', purpose: t('cookies.style'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.rowColors', purpose: t('cookies.rowColors'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.issueView', purpose: t('cookies.issueView'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.cmdVendor', purpose: t('cookies.cmdVendor'), duration: t('cookies.durPersistent'), demo: true },
    { key: 'pcap.symptom (sessionStorage)', purpose: t('cookies.symptom'), duration: t('cookies.durSession'), demo: false },
    { key: 'pcap.currentCase (sessionStorage)', purpose: t('cookies.currentCase'), duration: t('cookies.durSession'), demo: false },
    { key: 'pcapanalyzer (IndexedDB)', purpose: t('cookies.cases'), duration: t('cookies.durPersistent'), demo: false },
    { key: 'pcap.apiToken (sessionStorage)', purpose: t('cookies.apiToken'), duration: t('cookies.durSession'), demo: false },
    { key: 'sb-…-auth-token', purpose: t('cookies.auth'), duration: t('cookies.durAuth'), demo: false },
    { key: 'pcap.updateSkipped', purpose: t('cookies.updateSkipped'), duration: t('cookies.durPersistent'), demo: false },
    { key: 'pcap.noticeSeen', purpose: t('cookies.notice'), duration: t('cookies.durPersistent'), demo: true },
  ]
  // The demo build has no sign-in, API token, upload screen or saved cases: list only what it can store.
  const rows = DEMO_ONLY ? all.filter((row) => row.demo) : all
  return (
    <main className="policy">
      <a className="policy-back" href="#">
        ← {t('cookies.back')}
      </a>
      <h1>{t('cookies.title')}</h1>
      <p>{t('cookies.intro')}</p>
      <h2>{t('cookies.tableTitle')}</h2>
      <div className="policy-table-wrap">
        <table className="policy-table">
          <thead>
            <tr>
              <th scope="col">{t('cookies.colKey')}</th>
              <th scope="col">{t('cookies.colPurpose')}</th>
              <th scope="col">{t('cookies.colDuration')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.key}>
                <td>
                  <code>{row.key}</code>
                </td>
                <td>{row.purpose}</td>
                <td>{row.duration}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {CONTACT_ENABLED && <p>{t('cookies.turnstile')}</p>}
      <h2>{t('cookies.legalTitle')}</h2>
      <p>{t('cookies.legal')}</p>
      <h2>{t('cookies.deleteTitle')}</h2>
      <p>{t('cookies.delete')}</p>
      <h2>{t('cookies.contactTitle')}</h2>
      <p>
        {PUBLIC_SITE ? (
          <>
            {t('cookies.contactPublic')} <a href="#privacidad">{t('privacy.link')}</a>
          </>
        ) : (
          t('cookies.contactSelfHosted')
        )}
      </p>
    </main>
  )
}
