import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { pickInitialLang, translate, type Lang } from './i18n'
import { setFormatLang } from './format'
import { onLoginToken, shareToken } from './loginLink'
import { pickUiStyle, type UiStyle } from './uiStyle'

const TOKEN_KEY = 'pcap.apiToken'

type Theme = 'light' | 'dark'

interface Settings {
  lang: Lang
  theme: Theme
  uiStyle: UiStyle
  apiToken: string
  setLang: (lang: Lang) => void
  setTheme: (theme: Theme) => void
  setUiStyle: (style: UiStyle) => void
  setApiToken: (token: string) => void
  t: (key: string, params?: Record<string, string | number>) => string
}

const SettingsContext = createContext<Settings | null>(null)

function initialLang(): Lang {
  let stored: string | null = null
  try {
    stored = localStorage.getItem('pcap.lang')
  } catch {
    /* storage blocked: use the default language */
  }
  return pickInitialLang(stored)
}

function initialTheme(): Theme {
  const stored = localStorage.getItem('pcap.theme')
  if (stored === 'dark' || stored === 'light') return stored
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

function initialUiStyle(): UiStyle {
  try {
    return pickUiStyle(localStorage.getItem('pcap.style'))
  } catch {
    return 'full'
  }
}

export function SettingsProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang)
  const [theme, setThemeState] = useState<Theme>(initialTheme)
  const [uiStyle, setUiStyleState] = useState<UiStyle>(initialUiStyle)
  const [apiToken, setApiTokenState] = useState(() => sessionStorage.getItem(TOKEN_KEY) ?? '')

  // Keep the <html data-theme> attribute and number-formatting locale in sync.
  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])
  useEffect(() => {
    document.documentElement.dataset.style = uiStyle
  }, [uiStyle])
  useEffect(() => {
    setFormatLang(lang)
    document.documentElement.lang = lang
  }, [lang])

  const setLang = useCallback((next: Lang) => {
    localStorage.setItem('pcap.lang', next)
    setLangState(next)
  }, [])
  const setTheme = useCallback((next: Theme) => {
    localStorage.setItem('pcap.theme', next)
    setThemeState(next)
  }, [])
  const setUiStyle = useCallback((next: UiStyle) => {
    try {
      localStorage.setItem('pcap.style', next)
    } catch {
      /* storage blocked: the choice lasts for this page only */
    }
    setUiStyleState(next)
  }, [])
  const setApiToken = useCallback((next: string) => {
    if (next) sessionStorage.setItem(TOKEN_KEY, next)
    else sessionStorage.removeItem(TOKEN_KEY)
    setApiTokenState(next)
  }, [])

  // Token from the start script's one-time link, or from another open tab. It
  // never replaces one this tab already has, except when the link brought it.
  useEffect(
    () => onLoginToken((token, source) => {
      if (source === 'link' || !sessionStorage.getItem(TOKEN_KEY)) setApiToken(token)
    }),
    [setApiToken],
  )
  useEffect(() => shareToken(() => sessionStorage.getItem(TOKEN_KEY)), [])

  const value = useMemo<Settings>(
    () => ({
      lang,
      theme,
      uiStyle,
      apiToken,
      setLang,
      setTheme,
      setUiStyle,
      setApiToken,
      t: (key, params) => translate(lang, key, params),
    }),
    [lang, theme, uiStyle, apiToken, setLang, setTheme, setUiStyle, setApiToken],
  )

  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>
}

export function useSettings(): Settings {
  const ctx = useContext(SettingsContext)
  if (!ctx) throw new Error('useSettings must be used within SettingsProvider')
  return ctx
}
