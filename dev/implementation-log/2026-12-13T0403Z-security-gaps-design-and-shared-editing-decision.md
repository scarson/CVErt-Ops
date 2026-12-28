# Security gaps design and shared-editing decision

> **Date:** 2026-12-12
> **Branch:** `fix/plan-security-gaps`
> **Plan:** `dev/plans/2026-12-12-security-gaps-design.md` (fixes for the six security gaps that the 2026-11-14 PLAN.md review listed under "Open work" in §18)

## What was built

| Change | File | Description |
|---|---|---|
| Design | `dev/plans/2026-12-12-security-gaps-design.md` | Confirms each of the six gaps on `dev` at `a8ed5a32` and specifies the fix: MFA for GitHub, Google and OIDC sign-in; webhook signing secrets encrypted at rest; refresh-token rotation made atomic; `rotate-encryption-key` covering every encrypted column; Content-Security-Policy in the Go server and HSTS in Caddy. Records Sam's decisions. |
| Decision | `PLAN.md` §7.3, §18 | Watchlists, watchlist items, alert rules and scheduled reports are editable by every role with write access (`member`, `admin`, `owner`); no per-user ownership. Removed from "Open work". |

No code changed. The fixes are implemented in separate branches, one per batch.

## Key decisions

- **Sam's decisions (2026-12-12):** `SSO_ENCRYPTION_KEY` becomes required for `serve` and `worker`; the webhook migration drops existing plaintext secrets (development data only); refresh-token reuse inside the grace window with no usable replacement stays a 401 without revocation; shared editing for every role with write access.
- **Choices that carry out the existing design, not new decisions:** org SSO sign-in applies app MFA, because PLAN.md §7.4 states the mandates without an SSO exception; the remember-device cookie path widens to `/api/v1/auth`, because with `/api/v1/auth/login` the browser never sends it to the federated callbacks.
- **Key changes use a restart, not a reload.** A reload does not wait for requests that already read the old key, and it cannot remove a loaded key. Under Docker Compose, a restart does not apply changed environment variables; services must be recreated.

## Gotchas found during verification

- `docker/Caddyfile` said Caddy adds HSTS automatically. It does not: Caddy's documentation sets HSTS with the `header` directive. The shipped deployment sends no HSTS.
- `MarkRefreshTokenUsed` has no `used_at IS NULL` condition, so two concurrent refreshes with one token both succeed and leave two live chains.
- Slack-format webhook channels are signed like JSON ones; a change that treats "no secret" as normal for Slack would drop their signatures.
- `FRONTEND_URL` defaults to `/`, so building a redirect by concatenation gives `//login`, a network-path reference.
- Out of scope, reported to Sam: nothing writes the `encryption_sentinel` row that `EncryptionSentinelCheck` reads, so that doctor check always warns.

## Quality checks

- Three adversarial review rounds of the design by codex (`gpt-6.3-astra`, one session): 23 findings (15 major) in round 1, 15 in round 2, 8 in round 3; all addressed in the document. No tests run: documentation only.
