# Security headers: codex review round 2

> **Date:** 2026-12-12
> **Branch:** `claude/csp-hsts-5d5659`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §6 "Content-Security-Policy and HSTS"; follows the round 1 entry of the same date

## What was built

Round 2, in the same codex session, checked the round 1 fixes and accepted the declines. It found three minor problems and a nit; no third round was run.

| Change | File | Description |
|---|---|---|
| Smoke test | `docker/smoke-test.sh` | The SPA root's status, body and headers come from one request, and the status must be 200 (a 500 carrying the expected headers passed before). A CSP field holding a comma-separated list of policies fails like two CSP fields, since a browser enforces each policy in the list. |
| Docs | `.env.example`, `docs/deployment/tls.md` | `HSTS_MAX_AGE` is decimal digits; nothing validates it; Caddy substitutes it before parsing its config, so a malformed value can stop Caddy from loading it. |

## Declined

- **Checking huma's docs-page policy against the script and stylesheet URLs in its HTML.** That tests huma's own policy, not this change, whose test proves the middleware leaves huma's policy in place. The browser check rendered the docs page with no violations.

## Quality checks

- The status and comma patterns checked on synthetic input: `HTTP/2 200` and `HTTP/1.1 200 OK` accepted, `HTTP/2 500` rejected, a comma-joined CSP field rejected.
- `go test ./internal/securityheaders/ ./internal/api/... ./internal/doctor/... ./docker/... -count=1 -timeout=600s` at `11668c01`: pass (`internal/api` 96 s).
- `go test ./docker/ -run 'DevelopmentStackRendersFromEnvExample|HSTS' -count=1`: pass.
- `docker/smoke-test.sh`, run locally (Git Bash, Docker Desktop) after these changes: passed.
