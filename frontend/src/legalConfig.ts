// Who runs the public site (demo + contact form). The owner's identity is set at
// build time through Vercel environment variables, never committed to the repo:
//   VITE_LEGAL_OWNER    name or company of the data controller
//   VITE_LEGAL_EMAIL    contact address for privacy requests
//   VITE_LEGAL_ID       (optional) tax id (NIF/CIF)
//   VITE_LEGAL_ADDRESS  (optional) postal address
// Pure module: `node --test src/legalConfig.test.ts`.

export type LegalOwner = {
  name: string | null
  email: string | null
  taxId: string | null
  address: string | null
}

const clean = (value: string | undefined): string | null => {
  const text = (value ?? '').trim()
  return text ? text.slice(0, 200) : null
}

/** Reads the owner's details from the build environment. Missing values are null. */
export function readLegalOwner(env: Record<string, string | undefined>): LegalOwner {
  const email = clean(env.VITE_LEGAL_EMAIL)
  return {
    name: clean(env.VITE_LEGAL_OWNER),
    // An obviously broken address would only mislead: drop it.
    email: email && /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/.test(email) ? email : null,
    taxId: clean(env.VITE_LEGAL_ID),
    address: clean(env.VITE_LEGAL_ADDRESS),
  }
}

/** True when the page can name a controller people can reach. */
export function isComplete(owner: LegalOwner): boolean {
  return Boolean(owner.name && owner.email)
}
