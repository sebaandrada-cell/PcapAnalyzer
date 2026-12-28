import { CONTACT_ENABLED } from '../contactConfig'
import { isComplete, readLegalOwner } from '../legalConfig'
import { useSettings } from '../settings'

const OWNER = readLegalOwner({
  VITE_LEGAL_OWNER: import.meta.env.VITE_LEGAL_OWNER as string | undefined,
  VITE_LEGAL_EMAIL: import.meta.env.VITE_LEGAL_EMAIL as string | undefined,
  VITE_LEGAL_ID: import.meta.env.VITE_LEGAL_ID as string | undefined,
  VITE_LEGAL_ADDRESS: import.meta.env.VITE_LEGAL_ADDRESS as string | undefined,
})

// Legal notice (LSSI art. 10) and privacy policy (GDPR art. 13) of the public
// site: the demo and its contact form. Reached through `#privacidad`.
export default function PrivacyPolicy() {
  const { t } = useSettings()
  const sections = ['visit', 'contact', 'download', 'basis', 'recipients', 'retention', 'rights', 'software', 'terms'] as const
  return (
    <main className="policy">
      <a className="policy-back" href="#">
        ← {t('cookies.back')}
      </a>
      <h1>{t('privacy.title')}</h1>
      <p>{t('privacy.intro')}</p>
      <h2>{t('privacy.ownerTitle')}</h2>
      {isComplete(OWNER) ? (
        <ul>
          <li>
            {t('privacy.ownerName')}: {OWNER.name}
          </li>
          {OWNER.taxId && (
            <li>
              {t('privacy.ownerTaxId')}: {OWNER.taxId}
            </li>
          )}
          {OWNER.address && (
            <li>
              {t('privacy.ownerAddress')}: {OWNER.address}
            </li>
          )}
          <li>
            {t('privacy.ownerEmail')}: <a href={`mailto:${OWNER.email}`}>{OWNER.email}</a>
          </li>
        </ul>
      ) : (
        <p>
          {t('privacy.ownerMissing')} {CONTACT_ENABLED && <a href="#contacto">{t('contact.link')}</a>}
        </p>
      )}
      {sections.map((key) => (
        <section key={key}>
          <h2>{t(`privacy.${key}Title`)}</h2>
          <p>{t(`privacy.${key}`)}</p>
        </section>
      ))}
      <p>
        <a href="#cookies">{t('privacy.cookiesLink')}</a> ·{' '}
        <a href="/third-party-licenses.md">{t('privacy.licensesLink')}</a>
      </p>
    </main>
  )
}
