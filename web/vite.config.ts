import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev: Vite on :5173 proxies /api to the ASP.NET Core API.
// Build: output goes straight into the API's wwwroot so one Windows Service serves everything.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': { target: 'https://localhost:7180', changeOrigin: false, secure: false },
    },
  },
  build: {
    outDir: '../src/ServerGuard.Api/wwwroot',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
    // Split big libraries into their own cached files instead of one growing bundle.
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined
          if (id.includes('recharts') || id.includes('d3-') || id.includes('victory')) return 'charts'
          if (id.includes('@mui/icons-material')) return 'icons'
          return undefined
        },
      },
    },
  },
})
