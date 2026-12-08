import { useEffect, useMemo, type ReactNode } from 'react'
import { CacheProvider } from '@emotion/react'
import createCache from '@emotion/cache'
import { prefixer } from 'stylis'
import rtlPlugin from 'stylis-plugin-rtl'
import { CssBaseline, ThemeProvider, createTheme, useMediaQuery } from '@mui/material'
import { useTranslation } from 'react-i18next'

const rtlCache = createCache({ key: 'muirtl', stylisPlugins: [prefixer, rtlPlugin] })
const ltrCache = createCache({ key: 'muiltr', stylisPlugins: [prefixer] })

export function AppTheme({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation()
  const dark = useMediaQuery('(prefers-color-scheme: dark)')
  const direction = i18n.language === 'ar' ? 'rtl' : 'ltr'

  useEffect(() => {
    document.documentElement.dir = direction
    document.documentElement.lang = i18n.language
  }, [direction, i18n.language])

  const theme = useMemo(() => createTheme({
    direction,
    palette: {
      mode: dark ? 'dark' : 'light',
      primary: { main: '#1565c0' },
      secondary: { main: '#00897b' },
      background: dark ? { default: '#0f1419', paper: '#161c23' } : { default: '#f4f6f9', paper: '#ffffff' },
    },
    shape: { borderRadius: 10 },
    typography: { fontFamily: '"Segoe UI", Tahoma, "Noto Sans Arabic", Arial, sans-serif' },
    components: {
      MuiCard: { defaultProps: { variant: 'outlined' } },
      MuiButton: { defaultProps: { disableElevation: true } },
    },
  }), [direction, dark])

  return (
    <CacheProvider value={direction === 'rtl' ? rtlCache : ltrCache}>
      <ThemeProvider theme={theme}>
        <CssBaseline />
        {children}
      </ThemeProvider>
    </CacheProvider>
  )
}
