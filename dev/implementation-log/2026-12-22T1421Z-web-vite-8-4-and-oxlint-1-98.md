# Web Build Tooling: Vite 8.4.4 and oxlint 1.98.0

> **Date:** 2026-12-22
> **Branch:** `claude/web-deps`

## What was built

| Area | Files | Change |
|---|---|---|
| Vite | `web/package.json`, `web/package-lock.json` | `vite` 8.3.5 to 8.4.4, with the versions it requires: `rolldown` 1.5.1, `@oxc-project/types` 0.163.0, `postcss` 8.5.35, `source-map-js` 1.3.0 |
| Lint | `web/package.json`, `web/package-lock.json` | `oxlint` and `eslint-plugin-oxlint` 1.97.0 to 1.98.0 |

## Key implementation decisions

- **8.4.4 is locked, not 8.4.5**: 8.4.4 is the version Dependabot proposed; 8.4.5 was one day old.
- **`cross-spawn` and `minimatch` are unchanged**: the lockfile resolves 7.1.2 and 11.0.13. `@redocly/openapi-core` pins `minimatch` 5, which stays at 5.1.9.
- **No Vite config change**: 8.4 deprecates `css.devSourcemap` and `--configLoader=runner` and removes `optimizeDeps.rollupOptions`; `web/vite.config.ts` uses none of them.

## Gotchas discovered

- Vite 8.4 adds an optional dependency, `napi-windows-process-start-time` 0.1.0, a native addon that npm installs on Windows only.
- On a heavily loaded machine, component tests can exceed Vitest's 5 s default timeout.

## Quality checks

- `npm run lint`, `npm run type-check`, `npm run build`, `go build ./...`: pass.
- `npx vitest run`: 697 tests pass. An earlier run on the same code had two 5 s timeouts under load.
- `npm run dev` serves the sign-in page, rendered in headless Chromium.
- `npm audit`: reports `glob` 10.5.0 (and `js-beautify` 1.15.4, which depends on it), `parse5` and `semver`.
- Go tests not run (no Go changes).
