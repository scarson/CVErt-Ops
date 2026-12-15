// ABOUTME: Vitest configuration for the CVErt Ops frontend.
// ABOUTME: Extends vite.config.ts with the jsdom environment, test exclusions and the test root.

import { fileURLToPath } from 'node:url'
import { mergeConfig, defineConfig, configDefaults } from 'vitest/config'
import viteConfig from './vite.config.ts'

export default defineConfig((configEnv) =>
  mergeConfig(
    viteConfig(configEnv),
    defineConfig({
      test: {
        environment: 'jsdom',
        exclude: [...configDefaults.exclude, 'e2e/**'],
        root: fileURLToPath(new URL('./', import.meta.url)),
        deps: {
          optimizer: {
            client: {
              // reka-ui's index re-exports every primitive; pre-bundling it loads one file per worker.
              enabled: true,
              include: ['reka-ui'],
            },
          },
        },
      },
    }),
  ),
)
