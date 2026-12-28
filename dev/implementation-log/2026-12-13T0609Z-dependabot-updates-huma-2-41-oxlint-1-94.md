# Dependabot updates: huma 2.41, oxlint 1.94, x/net 0.64

## What was built

| Change | Files | Description |
|---|---|---|
| huma 2.37.3 → 2.41.0 | `go.mod`, `go.sum` | Dependabot 277. Brings `golang.org/x/crypto` 0.59, `x/sys` 0.50, `x/text` 0.44, `klauspost/compress` 1.20.4, `protobuf` 1.36.12 and other indirect updates. Fixes a panic on a malformed `Accept` header (2.40.0) and a request-validation bypass through case-variant or duplicate JSON keys (2.41.0). |
| caarlos0/env 11.4.1 → 11.4.2 | `go.mod`, `go.sum` | Dependabot 279. |
| golang.org/x/net 0.63.0 → 0.64.0 | `go.mod`, `go.sum` | Not from dependabot. Fixes GO-2026-7051 and GO-2026-7052, which govulncheck reported after the huma update. Moves `golang.org/x/crypto` to 0.60.0. |
| oxlint and eslint-plugin-oxlint 1.61 → 1.94 | `web/package.json`, `web/package-lock.json` | Dependabot 278 (the `oxlint` group). |
| `vitest/expect-expect` assertion helpers | `web/.oxlintrc.json` | oxlint 1.94 enables `vitest/expect-expect`. Two tests in `src/router/__tests__/guards.test.ts` assert only through the `expectSessionEnded` helper and were flagged. `assertFunctionNames` is now `expect*`, `assert`, `assertType`. |
| cross-spawn 7.0.6 → 7.1.2 | `web/package-lock.json` | Dependabot 282, a security update (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f, all Windows-only command or argument injection). Opened against `main`; cherry-picked onto `dev`. |
| actions/setup-go 7.0.0 → 7.1.0, actions/setup-node 7.1.0 → 7.2.0 | `.github/workflows/ci.yml` | Dependabot 280 and 281. Both stay pinned by commit SHA. |

## Key decisions

- **One combined branch instead of merging each dependabot PR.** CI runs only for pull requests to `main`, so the five PRs to `dev` had no CI. Combining them allowed one local verification of the result that lands.
- **cross-spawn was cherry-picked, not merged.** Its branch is based on `main`. Merging it into a `dev` branch brought in a plan document that exists on `main` and not on `dev`.
- **huma behavior changes checked against our code.** No operation uses `RawBody`, so the 1 MiB default limit on raw bodies in 2.40.0 does not apply. `TestOpenAPISpec` passes against the committed `openapi.json`, so the schema changes in 2.40 and 2.41 (nullable pointers to string-typed arrays, bounds on small integer types, empty `tokenUrl`) change nothing in our spec, and the regenerated `web/src/lib/api/schema.d.ts` is identical.
- **`expect*` wildcard, not a single helper name.** Future `expect…` helpers are accepted without a config change. If oxlint did not expand the wildcard, every test that uses plain `expect` would fail the rule. Lint passes, and a probe test with no assertions is still flagged.

## Gotchas discovered

- Dependabot PRs to `dev` still get no CI other than CodeQL (also recorded in the 2026-11-18 dependency entry).

## Not addressed

- govulncheck still reports GO-2026-7037, GO-2026-7038, GO-2026-7039 and GO-2026-7049 in the Go 1.27.4 standard library (`net/http`, `mime/multipart`, `encoding/json`), fixed in Go 1.27.5. CI installs the newest 1.27 patch release. The `go 1.27.4` line in `go.mod` and this host's toolchain are not changed here.

## Quality checks

- `go build ./...`: succeeds. `go mod tidy`: no content change. `go mod verify`: all modules verified. `golangci-lint run --allow-parallel-runners`: 0 issues.
- `go test -count=1 ./internal/api/ ./internal/config/`: pass (api 202 s). `go test ./internal/auth/... ./internal/crypto/...` after the x/crypto 0.60 bump: pass.
- `npm ci`; `npm run lint`: clean, `--fix` changed no files; `vue-tsc --build`: clean; `vitest run`: 666 of 666 pass; `npm run generate-api`: no change; `npm run build`: succeeds.
- Full `go test ./...`: not run.
