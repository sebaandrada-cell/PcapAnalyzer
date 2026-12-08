import { isDemoOnly } from './demoOnly'

// The contact form only exists on our hosted beta, where VITE_TURNSTILE_SITE_KEY is set at build time.
// The self-hosted customer download has no /api/contacto, so it must not show a "Contact" link.
export const TURNSTILE_SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY as string | undefined
export const CONTACT_ENABLED = Boolean(TURNSTILE_SITE_KEY)

// The public site (demo build or a build with the contact form) has a legal notice and
// privacy policy. The self-hosted download collects nothing for us, so it has neither.
export const PUBLIC_SITE = CONTACT_ENABLED || isDemoOnly(import.meta.env.VITE_DEMO_ONLY as string | undefined)
