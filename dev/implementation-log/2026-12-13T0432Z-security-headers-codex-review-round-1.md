# Security headers: codex review round 1

> **Date:** 2026-12-12
> **Branch:** `claude/csp-hsts-5d5659`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §6 "Content-Security-Policy and HSTS"; follows the review-fixes entry of the same date

## What was built

An adversarial codex review (`gpt-6.3-astra`) of the branch against design §6 found no major problems and ten minor or nit findings. A re-review of the previous fix commit by a subagent found two more.

| Change | File | Description |
|---|---|---|
| API tests | `internal/api/smoke_test.go` | Each security header must arrive exactly once with its value (`Header.Values`), since a browser enforces every CSP value it receives. The docs-page test checks that huma's `script-src` and `style-src` each allow unpkg, not just that unpkg appears somewhere. The API-route test asserts the 401 it gets (the comment wrongly predicted a 500 from the nil store). The file gains its `ABOUTME:` lines. |
| Compose test | `docker/compose_test.go` | An explicitly empty `HSTS_MAX_AGE=` renders as `0`. The failure message prints the value, not a pointer. |
| Smoke test | `docker/smoke-test.sh` | A failed `curl` for the headers calls `fail`, so a partial transfer cannot pass. HSTS must be exactly one line equal to `max-age=600`; the CSP must be exactly one line. |
| Docs | `.env.example`, `docs/deployment/tls.md`, `PLAN.md`, `internal/securityheaders/securityheaders.go`, two log entries | `HSTS_MAX_AGE` is a whole number of seconds and nothing checks it. The SPA uses the system's fonts (the build has no font files); the policy comment and PLAN.md no longer say fonts load from `/assets/`. Two log statements corrected. |

## Declined

- **Validating `HSTS_MAX_AGE` at deploy time.** Compose and Caddy do not check it; a non-numeric value yields a header browsers ignore, which is the same as no HSTS. Documented instead.
- **Exactly one value in the doctor check.** A second CSP value can only narrow what the first allows, and the API tests already require exactly one.
- **Comparing the full CSP value in the smoke test.** The Go tests pin the value; the smoke test checks that it arrives through Caddy, once, with its first and last directives.
- **Making the other `curl` assignments in `smoke-test.sh` call `fail`.** They predate this branch; CI still fails on them, only with less output.

## Quality checks

- `go test ./internal/api/ ./internal/doctor/ ./docker/ -run 'SecurityHeaders|HSTS' -count=1`: pass.
- The smoke-test assertions checked on synthetic header blocks: a duplicated HSTS line, two CSP lines and a policy without `frame-ancestors` are each rejected.
- `golangci-lint run --allow-parallel-runners` on the touched packages: 0 issues.
