# DBSC commit 7: the DBSC refresh endpoint

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 9 (the execution table's commit 7).

## What was built

`dbscRefreshHandler` (`internal/api/dbsc.go`) is a plain chi handler. Task 10 routes it. It runs these steps in the plan's order:

1. Requires `Sec-Fetch-Site: same-origin`, else answers 400.
2. Applies the rate limit, else answers 429.
3. Bounds the request by the deadline.
4. Reads the session ID header. An empty header answers 400. A value that is not a UUID, or an unknown, ended or unregistered session, gets termination instructions echoing the header. An unregistered session's row is left live, because its refresh token still works.
5. Applies the newer-session rule. If the request carries an unexpired access cookie of another session that is live and newer, the refreshing session is ended (reason `sign_in`) and terminated.
6. With no proof, answers 403 with a challenge.
7. With a proof that fails verification against the stored key, writes `auth.dbsc_proof_invalid`, ends the session (reason `invalid_proof`) and terminates it.
8. Calls `RenewDBSCSession`:
   - A used or unknown challenge, or a replaced key, gets 403 with a fresh challenge and never ends the session. Chrome resends its cached proof, and this is that case.
   - An ended session or an unregistered one gets termination.
   - An accepted proof gets 200 with an empty body, a 10-minute access cookie and the next challenge. On the first renewal, which confirms the session, the response also clears the refresh cookie.

Every store error and the deadline answer 503. A refusal is never answered with an empty 200, because Chrome counts an empty 200 as success.

## Tests

The plan's Task 9 list is covered in full, plus three extra tests:
- `TestDBSCRefresh_EmptySessionID400`;
- the newer-session rule with an expired cookie and with an ended newer session;
- a store error answering 503 on both the challenge and the renewal paths.

All 21 tests failed against a stub first. Five deliberate mutations were each caught:
- terminating on a used challenge;
- turning off the newer-session rule;
- ignoring liveness in that rule;
- not clearing the refresh cookie;
- not writing the event.

## Reviews

Spec review: compliant. Two test notes go to the group C batch review:
- the confirmation-race test ends the session with hand-written SQL;
- no test covers the 503 paths of `EndBrowserSession` in the newer-session and invalid-proof steps.

## Verification

- V7 passes: 62 API tests.
- `./internal/secure` passes.
- golangci-lint reports 0 issues.
