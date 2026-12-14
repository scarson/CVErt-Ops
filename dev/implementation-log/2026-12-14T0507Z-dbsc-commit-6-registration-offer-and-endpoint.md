# DBSC commit 6: registration offer and registration endpoint

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 8 (the execution table's commit 6).

## What was built

- **The DBSC wire formats** are in `internal/api/dbsc.go`, exactly as the plan and the prototype results (Q2) give them:
  - `registrationHeader` lists ES256 first;
  - `challengeHeader`;
  - `sessionInstructions` excludes only `/assets/` from the scope, and sets no `scope.origin` and no domain;
  - `terminationInstructions`;
  - `newDBSCChallenge` returns 32 random bytes, base64url without padding.
- **`/auth/me` offers registration.** The offer requires `srv.dbscActive()` (for now, `COOKIE_SECURE`) and an access token naming a session. The response then carries `Secure-Session-Registration`. A store error is logged as a warning, and `/auth/me` still answers 200 without the header.
- **`dbscRegisterHandler`** is a plain chi handler. huma would wrap errors in problem JSON, and Chrome reads the status codes. It does the following, in order:
  1. Requires `Sec-Fetch-Site: same-origin`, else answers 400.
  2. Applies the rate limit, else answers 429 with `Retry-After`.
  3. Bounds the request by `srv.dbscDeadline`.
  4. Verifies the proof.
  5. Registers the key. A store error or the deadline answers 503, which Chrome treats as temporary. Any refusal answers 400.
  6. On success, sets a 10-minute access cookie naming the session, sends the first refresh challenge in advance, and returns the session instructions.

  The refresh cookie is left alone: confirmation at the first DBSC refresh retires it.
- **Not routed yet.** Task 10 adds the route and the CSRF exemption. Until then, the tests mount the handler directly.
- **Generated artifacts.** `openapi.json` and `schema.d.ts` gain the response header on get-me.

## Tests

`dbscBrowser` (`dbsc_testhelpers_test.go`) plays Chrome's side with a software key:
- it sends the headers Chrome sends;
- it signs ES256 and RS256 proofs;
- it records each challenge it receives.

All of the plan's Task 8 tests are present, plus `TestDBSCRegister_RateLimited429` and `TestDBSCWireFormats`. `TestDBSCRegister_DeadlineExceeded` was checked to fail when the handler uses the 5-second constant instead of the server field.

## Reviews

Spec review: compliant. It accepted the deviations recorded under the Task 8 heading in the plan.

## Verification

- V6 passes: 30 tests.
- `TestMe|TestLogin` passes: 34 tests.
- `TestDBSCWireFormats` passes.
- golangci-lint reports 0 issues.
