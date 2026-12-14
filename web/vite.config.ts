// ABOUTME: Vite configuration for the CVErt Ops frontend.
// ABOUTME: Includes Tailwind CSS v4, Vue, path aliases, API proxy, optional dev HTTPS, and Vitest.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { defineConfig } from 'vitest/config'
import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'

// The dev server serves HTTPS when both variables name PEM files, such as the
// ones scripts/dev-tls-cert.sh writes to .dev-tls/. Chrome processes DBSC
// (device-bound sessions) only over TLS: docs/development/dbsc-local-testing.md.
const httpsCertPath = process.env.VITE_DEV_HTTPS_CERT
const httpsKeyPath = process.env.VITE_DEV_HTTPS_KEY
if (Boolean(httpsCertPath) !== Boolean(httpsKeyPath)) {
  throw new Error('Set both VITE_DEV_HTTPS_CERT and VITE_DEV_HTTPS_KEY, or neither')
}
const https =
  httpsCertPath && httpsKeyPath
    ? { cert: readFileSync(httpsCertPath), key: readFileSync(httpsKeyPath) }
    : undefined

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
    },
  },
  server: {
    ...(https ? { https } : {}),
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    include: ['src/**/*.{test,spec}.{ts,tsx}'],
    exclude: ['node_modules', 'dist'],
  },
})
