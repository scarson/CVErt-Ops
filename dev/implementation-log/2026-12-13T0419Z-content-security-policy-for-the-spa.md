# Content-Security-Policy for the SPA

> **Date:** 2026-12-12
> **Branch:** `claude/csp-hsts-5d5659`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` §6 "Content-Security-Policy and HSTS" (final at `437ff4b1`), the CSP half

## What was built

| Change | File | Description |
|---|---|---|
| Header list | `internal/securityheaders/securityheaders.go` | One ordered list of the four security headers and their values, with the policy as `ContentSecurityPolicy`. The server middleware and the doctor check both read it, so the check cannot drift from what the server sends. |
| Middleware | `internal/api/server.go` | The first middleware sets every header in the list before the next handler runs. A handler that sets its own value replaces it; huma's docs page does so for the CSP. |
| Doctor | `internal/doctor/checks.go` | `SecurityHeadersCheck` compares each header in the list on `/healthz`, CSP included. It still runs only when it has a server address (the admin doctor endpoint), not from the CLI. |
| Tests | `internal/api/smoke_test.go`, `internal/doctor/doctor_test.go` | The CSP on `/healthz`, an API route, the SPA root and the SPA fallback; the docs page keeps huma's own policy (exactly one CSP value, allowing unpkg) and still gets `X-Frame-Options`; doctor fails when the CSP is missing. The API tests spell the policy out literally rather than reading the constant. |

Policy: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.

## Browser check

The SPA was built from this branch (`npm ci && npm run build`), served by `cvert-ops serve` against a disposable Postgres 18 container (app role created by `docker/init-app-role.sh`, migrations applied), with one account, one org, one watchlist and the KEV feed ingested so the CVE pages had data.

Detection: a `securitypolicyviolation` listener. The built-in browser's console tool did not show CSP violation messages: a deliberately injected inline `<style>` was reported by the listener and absent from the console output. So the console alone is not evidence of a clean page.

- **Design policy (`style-src 'self' 'unsafe-inline'`):** no violations. Checked twice: in the built-in browser, by SPA route changes after installing the listener (13 routes); and in Playwright with the listener installed by an init script before any page script ran, with a full page load of every route: `/login`, `/register`, `/forgot-password`, `/cves`, `/cves/CVE-2021-42321`, `/watchlists`, a watchlist's page, `/settings/members`, `/settings/groups`, `/settings/account` and the seven `/admin/*` pages, plus the Add Item dialog's ecosystem select popup. `/api/v1/docs` rendered Stoplight Elements under huma's own policy with no violations.
- **`style-src 'self'` alone:** one violation, `style-src-elem` for an inline `<style>` element, raised when the ecosystem select in the Add Item dialog opens. reka-ui 2.11's `SelectViewport` renders that element to hide the list's scrollbar; with it blocked, the list shows a scrollbar. No other page or component (dialogs, organization menu, CVE detail, feed run) raised one, and no script violation appeared. So `'unsafe-inline'` stays, as the design said it would if the check found a violation. reka-ui accepts a CSP nonce through its `ConfigProvider`, but a nonce needs a per-response value written into the static `index.html`, which this change does not do.

## Key decisions

- **One shared header list, in its own package.** `internal/api` imports `internal/doctor`, so the doctor package cannot import the policy from the API package. A small package avoids copying the 200-character policy into both.
- **Toasts are unstyled, unrelated to CSP.** During the check, a vue-sonner toast rendered as a zero-height static element at the bottom of the page. vue-sonner 2 ships its CSS as `vue-sonner/style.css`, which the SPA never imports, and the built CSS has no sonner rules, so this happens under any policy. Reported as a follow-up, not fixed here.

## Quality checks

- New CSP assertions failed first (no header), then passed; the doctor test for a missing CSP failed first, then passed.
- `go test ./internal/api/ ./internal/doctor/ -run 'SecurityHeaders|AdminDoctor' -count=1`: pass.
- `golangci-lint run --allow-parallel-runners` on the touched packages: 0 issues.
