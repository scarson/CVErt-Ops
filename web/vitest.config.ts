import { fileURLToPath } from 'node:url'
import { mergeConfig, defineConfig, configDefaults } from 'vitest/config'
import viteConfig from './vite.config.ts'

export default mergeConfig(
  viteConfig,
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
)
