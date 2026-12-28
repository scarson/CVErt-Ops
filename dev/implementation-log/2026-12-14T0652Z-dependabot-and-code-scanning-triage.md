# Dependabot and code scanning triage

> **Date:** 2026-12-14
> **Commits:** `934c0793` on `claude/security-alert-triage`
> **Scope:** open Dependabot alerts 134, 135, 137 and open CodeQL alerts 19 to 26 and 30, all reported against `main` (`b90014c9`)

## What was done

| Alert | Finding | Action |
|---|---|---|
| Dependabot 134, minimatch GHSA-3924-r96c-gp9w (low) | `dev` still locked the hoisted `node_modules/minimatch` at 11.0.9, inside the affected range 11.0.6 to 11.0.9. Dev-only: eslint, `@eslint/config-array`, typescript-estree, and editorconfig and glob through the js-beautify overrides. | Lockfile entry bumped to 11.0.13 (`934c0793`). |
| Dependabot 135 and 137, cross-spawn GHSA-m6qr-m48x-3xhh and GHSA-w3gc-668g-rf8f (high) | `main` locks 7.0.6. `dev` already locks 7.1.2 (Dependabot PR, `f388e312`), past both fixes (7.1.0 and 7.1.1). | None. The alerts close when `dev` is merged to `main`. |
| CodeQL 19 to 26 and 30, `go/log-injection` | Every flagged call is an `slog` call that passes the request or feed value as a structured attribute. Production logs through `slog.JSONHandler` or `slog.TextHandler` wrapped in `internal/log.NewHandler`, which passes attributes through and never puts them in the message. Both stdlib handlers escape CR, LF and `"` in attribute values, so a value cannot start a second log line. In `internal/api/feeds.go` the value is also checked against the feed allowlist (`ingest.IsKnownFeed`) before it is logged. | Dismissed on GitHub as false positives, with this reasoning. No code change. |

## Key decisions

- **Lockfile edited by hand.** `npm update minimatch` with the host's npm 11.4.2 also removed every `libc` field from the lockfile. Linux CI uses those fields to choose between the glibc and musl builds of optional native packages. So only the `version`, `resolved` and `integrity` of the one entry were changed. 11.0.13 has the same dependencies as 11.0.9 and 11.0.10, and `npm ci` checked the integrity hash against the registry tarball.
- **11.0.13, not the minimum fix 11.0.10.** 11.0.11 to 11.0.13 only fix bugs: the options cache key, validation of the limit options, and literal brackets when brace alternatives are merged. Each release has SLSA provenance. 11.0.13 is also the version `npm update` picks within the existing ranges.
- **js-beautify override floors left at `^11.0.9`.** The lockfile decides what `npm ci` installs. Raising only the override floors would not raise eslint's floor (`^11.0.5`) or typescript-estree's (`^11.0.1`).
- **glob 10.5.0 left in place.** After the bump, `npm audit` still reports two moderate glob advisories that Dependabot had not raised: GHSA-3g3m-2fjr-6pw4 (an AbortSignal timeout can be bypassed) and GHSA-c6wh-w8c3-cv3g (an absolute `ignore` pattern is skipped when the root path contains braces). glob is a dependency of js-beautify, which `@vue/test-utils` loads only through `js-beautify/js/index.js` → `./src/index`. Only js-beautify's `cli.js` requires glob, so glob is never loaded here. Clearing the advisories would need js-beautify 2.x or an override onto glob 14.0.6 or later, a major-version jump for code that never runs.

## Gotchas

- `npm ls` reports `invalid: "^11.0.9" from node_modules/glob` for minimatch both before and after the bump. That is how npm reports a version range replaced by an `overrides` entry (js-beautify's glob declares `^9.0.4`). It is not a broken tree.
- Code scanning runs only on `main` (GitHub default setup, not `ci.yml`), so its alerts can lag far behind `dev`.

## Quality checks

- Probe: an `slog` record with a value holding `\n`, `\r\n`, `"` and a JSON object, written by both stdlib handlers, came out as one escaped line per handler.
- In `web/` at `934c0793`: `npm ci` clean, `npm run lint` (oxlint and eslint) clean with no files changed, `npm run type-check` clean, `npm run test:unit` passed (50 files, 696 tests). Go code is unchanged, so no Go tests were run. Full suite not run.
