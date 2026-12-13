# HSTS from Caddy with HSTS_MAX_AGE

> **Date:** 2026-12-12
> **Branch:** `claude/csp-hsts-5d5659`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §6 "Content-Security-Policy and HSTS" (final at `437ff4b1`), the HSTS half

## What was built

| Change | File | Description |
|---|---|---|
| Caddy | `docker/Caddyfile` | `header Strict-Transport-Security "max-age={$HSTS_MAX_AGE:0}"` in the site block. The header comment no longer claims Caddy adds HSTS on its own, and says why the default is `0` and why `includeSubDomains` and `preload` are not sent. |
| Compose | `docker/compose.yml` | The Caddy service gets `HSTS_MAX_AGE: ${HSTS_MAX_AGE:-0}`, so the container always receives a value: `0` when the setting is unset or empty. Compose does not check that the value is a number. `compose.prod.yml` does not override Caddy's environment, so it needs no change. |
| Render test | `docker/compose_test.go` | `TestProductionCaddyReceivesHSTSMaxAge`: with `HSTS_MAX_AGE=31536000` in the env file the rendered production Caddy service has that value; with it omitted, `0`. |
| Smoke test | `docker/smoke-test.sh` | Sets `HSTS_MAX_AGE=600` and asserts `Strict-Transport-Security: max-age=600` on the SPA root through Caddy over HTTPS, and a `Content-Security-Policy` containing `script-src 'self';` on the same response. Header names are matched case-insensitively (Caddy answers over HTTP/2, in lower case). |
| Docs | `.env.example`, `docs/deployment/tls.md`, `docs/deployment/getting-started.md`, `PLAN.md` §18.3, `CLAUDE.md`/`AGENTS.md` | `HSTS_MAX_AGE` documented, production value `31536000`; an operator with their own TLS proxy sets HSTS there (nginx example). PLAN.md §18.3 describes the built headers and the "no Content-Security-Policy or HSTS" item leaves the §18 Open work list. |

## Key decisions

- **HSTS only in the proxy.** The Go server never terminates TLS, so it cannot know whether a request arrived over HTTPS; the TLS terminator sends the header.
- **Checked with `caddy adapt`.** In `caddy:2-alpine`, the Caddyfile adapts to a `headers` handler setting `Strict-Transport-Security: max-age=123` with `HSTS_MAX_AGE=123`, and `max-age=0` with the variable unset.

## Quality checks

- The render test failed first (Caddy had no `HSTS_MAX_AGE`), then passed.
- `go test ./docker/ -run 'HSTS|DevelopmentStackRendersFromEnvExample|ProductionRender' -count=1`: pass.
- `golangci-lint run --allow-parallel-runners` on the touched packages: 0 issues.
- `docker/smoke-test.sh`, run locally on Windows (Git Bash, Docker Desktop): passed, including "Caddy sends Strict-Transport-Security with HSTS_MAX_AGE" and "the web UI is served with a Content-Security-Policy".
