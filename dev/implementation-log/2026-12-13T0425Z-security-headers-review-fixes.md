# Security headers: review fixes

> **Date:** 2026-12-12
> **Branch:** `claude/csp-hsts-5d5659`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §6 "Content-Security-Policy and HSTS"; follows the CSP and HSTS entries of the same date

## What was built

A spec-compliance review and a code-quality review (subagents) of the CSP and HSTS commits found no major problems. Changes made from their findings:

| Change | File | Description |
|---|---|---|
| Package name | `internal/securityheaders` | Renamed from `internal/secheaders`, which read as a sibling of the unrelated `internal/secure` (security events). |
| Comments | `internal/securityheaders/securityheaders.go` | The policy's comment gives the reason for `style-src 'unsafe-inline'` (reka-ui's select popup `<style>` element). The package comment says "main HTTP router" in place of "every response": the docs page replaces the CSP and the metrics listener sends none of these headers. |
| Tests | `internal/doctor/doctor_test.go`, `internal/api/smoke_test.go`, `docker/compose_test.go` | The doctor pass case builds its stub's headers from `securityheaders.All()`; the API tests keep the literal policy, so one test still pins the exact value. Two comments corrected. |
| Smoke test | `docker/smoke-test.sh` | A failing `curl` now reaches `fail` (with compose logs) instead of ending the script under `set -e`. The CSP check also requires `frame-ancestors 'none'`, and its failure message no longer claims the header is missing when it is only different. |
| Docs | `.env.example`, `docs/deployment/tls.md`, `PLAN.md` §18.3 | `.env.example` described `localhost` as HTTP only; Caddy serves it over HTTPS from its local CA. The nginx example sends HSTS; a custom Caddyfile must keep the HSTS line. PLAN.md scopes the headers to the main listener. |

The HSTS entry was renamed to the time its commit landed (`0421Z`).

## Quality checks

- `go test ./internal/api/ ./internal/doctor/ ./docker/ -run 'SecurityHeaders|HSTS|AdminDoctor|ProductionRender|DevelopmentStackRendersFromEnvExample' -count=1`: pass.
- `golangci-lint run --allow-parallel-runners` on the touched packages: 0 issues. `bash -n docker/smoke-test.sh`: ok; the CSP pattern matches the served header and rejects a policy without `frame-ancestors`.
