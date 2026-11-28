// Demo-only build: the public site (Vercel) shows the pre-computed demo and
// nothing else — no sign-in screen and no backend calls. The hosted beta that
// needed a backend was retired; the product is the self-hosted download.

/** Value for VITE_DEMO_ONLY when the build environment does not set it: on Vercel, demo-only. */
export function demoOnlyDefault(env: Record<string, string | undefined>): string | undefined {
  if (env.VITE_DEMO_ONLY !== undefined) return env.VITE_DEMO_ONLY
  return env.VERCEL === '1' ? '1' : undefined
}

export function isDemoOnly(flag: string | undefined): boolean {
  return flag === '1'
}
