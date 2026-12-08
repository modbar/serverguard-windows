import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import './i18n'
import { AppTheme } from './theme'
import App from './App'
import { NotifyProvider } from './components/common'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // 4xx/503 (no permission, no domain yet) will not succeed on retry.
      retry: (count, error) => count < 1 && !((error as { status?: number }).status! >= 400 && (error as { status?: number }).status! < 504),
      refetchOnWindowFocus: false,
    },
  },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <AppTheme>
        <NotifyProvider>
          <App />
        </NotifyProvider>
      </AppTheme>
    </QueryClientProvider>
  </StrictMode>,
)
