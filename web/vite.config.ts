// ABOUTME: Vite configuration for the CVErt Ops frontend.
// ABOUTME: Includes Tailwind CSS v4, Vue, path aliases, API proxy, optional dev HTTPS, and Vitest.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { defineConfig } from 'vitest/config'
import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'

// devHttps returns the dev server's TLS certificate and key when DEV_HTTPS_CERT and
// DEV_HTTPS_KEY both name PEM files, such as the ones scripts/dev-tls-cert.sh writes
// to .dev-tls/, and undefined when neither is set. Relative paths resolve from web/.
// Chrome processes DBSC (device-bound sessions) only over TLS:
// docs/development/dbsc-local-testing.md. The names have no VITE_ prefix, so Vite
// does not expose them to client code through import.meta.env.
function devHttps(): { cert: Buffer; key: Buffer } | undefined {
  const certPath = process.env.DEV_HTTPS_CERT
  const keyPath = process.env.DEV_HTTPS_KEY
  if (!certPath && !keyPath) {
    return undefined
  }
  if (!certPath || !keyPath) {
    const missing = certPath ? 'DEV_HTTPS_KEY' : 'DEV_HTTPS_CERT'
    throw new Error(`${missing} is not set: set both DEV_HTTPS_CERT and DEV_HTTPS_KEY, or neither`)
  }
  return {
    cert: readFileSync(path.resolve(import.meta.dirname, certPath)),
    key: readFileSync(path.resolve(import.meta.dirname, keyPath)),
  }
}

export default defineConfig(({ command, isPreview }) => {
  // Only the dev server reads the files: not a build, not vite preview (which would
  // otherwise inherit server.https), and not Vitest, which loads this config with
  // command "serve" and sets VITEST.
  const https =
    command === 'serve' && isPreview !== true && !process.env.VITEST ? devHttps() : undefined
  return {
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
      // For src/__tests__/toasts.test.ts.
      css: { include: [/vue-sonner/] },
    },
  }
})
