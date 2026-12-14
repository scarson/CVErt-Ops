# DBSC commit 8: routing, configuration switch, metrics, and the group C review fixes

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 10 (the execution table's commit 8). The commit also carries the fixes from group C's batch review of Tasks 6, 8, 9 and 10. The plan's "## Task 10" note lists every one of them, and they override the texts of Tasks 6, 8 and 9.

## What was built (Task 10)

- **Routes.** `POST /api/v1/auth/dbsc/register` and `/refresh` are routed. `csrfProtect` exempts exactly these two paths, because Chrome's DBSC requests carry the access cookie and no `X-Requested-By`. Both endpoints check `Sec-Fetch-Site` and verify proofs instead.
- **Switch.** `DBSC_ENABLED` defaults to true. Registration is offered only when it and `COOKIE_SECURE` are both true. Sessions already bound keep renewing when it is false. It is documented in `.env.example` and `docs/deployment/getting-started.md`, logged in the config summary, reported by `/api/v1/admin/config`, and passed to the production container in `docker/compose.prod.yml`.
- **Metric.** `cvertops_dbsc_requests_total{endpoint, outcome}`. A wrapper counts each response exactly once from its status and headers: accepted, challenge, terminated, refused or temporary.
- **Inventories.** Both routes are listed as undocumented in the OpenAPI document, and denied to API keys.

## Group C review changes (security and protocol)

- **Registration requires the session's refresh cookie.** The token must belong to the session and be usable under `/auth/refresh`'s grace rule. Before this, a stolen access cookie alone could register an attacker's key and become a renewable session, and the first DBSC refresh then retired the victim's refresh tokens.
- **Newer-session refusal at registration.** Registration answers 400 when the request's access cookie names a newer live session.
- **The refresh endpoint's newer-session rule** runs inside `RenewDBSCSession`, under the lock, after the proof verifies and its challenge is consumed. A replayed or garbage proof can no longer end a session.
- **An invalid proof** terminates the browser's DBSC session and writes `auth.dbsc_proof_invalid`, but leaves the server session live. `invalid_proof` is removed from the `end_reason` CHECK in migration 000071.
- **Every accepted renewal clears the refresh cookie.**
- **Audience.** It is `EXTERNAL_URL` with any trailing `/` trimmed, followed by the path. A mismatch answers 503 and changes nothing. It is logged as ERROR on refresh and as WARN on registration, because registration proofs are self-signed.
- **Keys.** RSA keys must be 2048 to 4096 bits with `e` = 65537. The stored JWK holds only its canonical members.
- **Dedicated DBSC rate limits** replace the shared sign-in limiter. Per IP for both endpoints: 300 a minute, burst 100. Per session and client IP for refresh: one per 10 s, burst 10. DBSC traffic no longer spends the sign-in budget.

## Reviews

- **Spec reviews:** one each for Tasks 6, 8, 9 and 10.
- **Group C batch review:**
  - Round 1 ran three angles in parallel: protocol correctness, test quality, and a security review following the project's security-review checklist. The first fix batch applied 11 security and protocol changes, and a second applied 12 test-quality items.
  - Round 2 found nothing critical or important. Its 6 minor points were applied.
  - Round 3 found a stale comment on `EventAuthDBSCProofInvalid` and three wording points; all were fixed.

## Gotchas

- **`ReusedChallenge` passing for the wrong reason.** After registration began requiring the refresh cookie, `TestDBSCRegister_ReusedChallenge` passed because its second browser lacked that cookie, not because the challenge had been used. The test-quality fixes made it carry the session's cookies and add a positive control.
- **Draining the per-IP limiter in tests.** Its production rate refills every 200 ms, so draining it in a test is unreliable. Tests use a `frozenIPLimit` server option instead, which refills once an hour.

## Verification

Extended V8 passes on this tree. It runs:
- build and vet;
- `./migrations`, `./internal/auth`, `./internal/config`, `./internal/metrics`, `./internal/secure` and `./docker`;
- the whole `./internal/store` and `./internal/api` packages;
- golangci-lint, which reports 0 issues;
- `npm run type-check`.

The only changes after that run were comment-only.
