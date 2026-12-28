import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { demoOnlyDefault } from './src/demoOnly.ts'

// Vercel builds are demo-only (see src/demoOnly.ts). Vite reads VITE_* from
// process.env after this file runs, so the default is set here.
const demoOnly = demoOnlyDefault(process.env)
if (demoOnly !== undefined) process.env.VITE_DEMO_ONLY = demoOnly

// Dev proxy: the frontend talks to same-origin paths and Vite forwards them
// to the FastAPI backend, so no CORS is involved during development.
export default defineConfig({
  plugins: [react()],
  // MIT/ISC licenses require their notice to travel with the bundled code.
  build: { license: { fileName: 'third-party-licenses.md' } },
  server: {
    proxy: {
      '/analyze': 'http://127.0.0.1:8000',
      '/anonymize': 'http://127.0.0.1:8000',
      '/compare-points': 'http://127.0.0.1:8000',
      '/health': 'http://127.0.0.1:8000',
      '/diagnose': 'http://127.0.0.1:8000',
      '/query': 'http://127.0.0.1:8000',
      '/report': 'http://127.0.0.1:8000',
      '/jobs': 'http://127.0.0.1:8000',
      '/sessions': 'http://127.0.0.1:8000',
      '/login/': 'http://127.0.0.1:8000',
      '/ai/': 'http://127.0.0.1:8000',
    },
  },
})
