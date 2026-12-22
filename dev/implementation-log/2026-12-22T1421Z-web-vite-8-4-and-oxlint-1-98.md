# Web Build Tooling: Vite 8.4.4 and oxlint 1.98.0

> **Date:** 2026-12-22
> **Branch:** `claude/web-deps`

## What was built

| Area | Files | Change |
|---|---|---|
| Vite | `web/package.json`, `web/package-lock.json` | `vite` 8.3.5 to 8.4.4, with the versions it requires: `rolldown` 1.5.1, `@oxc-project/types` 0.163.0, `postcss` 8.5.35, `source-map-js` 1.3.0 |
| Lint | `web/package.json`, `web/package-lock.json` | `oxlint` and `eslint-plugin-oxlint` 1.97.0 to 1.98.0 |
| Transitive dev packages | `web/package-lock.json` | `parse5` 8.0.0 to 8.1.1 (with its `entities` 6.0.1 to 9.0.0), `semver` 7.7.4 to 7.8.6 |

## Key implementation decisions

- **8.4.4 is locked, not 8.4.5**: 8.4.4 is the version Dependabot proposed; 8.4.5 was one day old.
- **`cross-spawn` and `minimatch` are unchanged**: the lockfile resolves 7.1.2 and 11.0.13. `@redocly/openapi-core` pins `minimatch` 5, which stays at 5.1.9.
- **No Vite config change**: 8.4 deprecates `css.devSourcemap` and `--configLoader=runner` and removes `optimizeDeps.rollupOptions`; `web/vite.config.ts` uses none of them.
- **`glob` 10.5.0 and `js-beautify` 1.15.4 stay**, although `npm audit` reports them. `npm audit fix` downgrades them to 8.1.0 and 1.14.9 and adds the deprecated `inflight`. `@vue/test-utils` 2.5.0 brings `js-beautify` 2.0.3 and `glob` 13.0.7, which `npm audit` also reports. A release that is not reported (`glob` above 14.0.5) needs an override.

## Gotchas discovered

- Vite 8.4 adds an optional dependency, `napi-windows-process-start-time` 0.1.0, a native addon that npm installs on Windows only. It has no install script and has npm provenance.
- On a heavily loaded machine, component tests can exceed Vitest's 5 s default timeout.

## Quality checks

- `npm run lint`, `npm run type-check`, `npm run build`, `go build ./...`: pass.
- `npx vitest run`: 697 tests pass. A run before the `parse5` and `semver` updates had two 5 s timeouts under load, and its repeat passed.
- `npm run dev` serves the sign-in page, rendered in headless Chromium (checked before the `parse5` and `semver` updates).
- `npm audit`: 2 moderate, `glob` 10.5.0 and `js-beautify` 1.15.4, which depends on it.
- Go tests not run (no Go changes).
