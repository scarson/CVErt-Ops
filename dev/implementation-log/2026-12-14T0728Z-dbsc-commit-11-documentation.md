# DBSC commit 11: documentation

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 13 (the execution table's commit 11).

## What was written

- **`PLAN.md` §7.1, "Device-bound sessions (DBSC)".**
  - Session model and the conditions for DBSC to be active.
  - The registration offer and registration. The proof's key rules are checked before any store work, and the session, refresh-cookie, newer-session and user rules under the session lock.
  - Refresh, confirmation, termination and invalid proofs.
  - The newer-session rule, the `aud` rule, status codes, rate limits, the bound access-cookie lifetime and why it has a lower bound, and the sign-in and closed-session rules.
  - The metric, the protocol's limits, and two known gaps: a transient refresh failure during sign-in or logout, and late cookies.
  - It links the design spike, the prototype results, the plan and the runbook instead of repeating them.
- **Elsewhere in §7.1,** reconciled with the code:
  - Logout ends the sessions its cookies name.
  - The refresh cases are listed in the code's order, and include the closed-session 401.
  - Signing happens after the transaction. The session-row lock is what serializes refreshes.
  - The session-list sentence names `browser_sessions`.
  - The CSRF exemption.
  - Retention of challenges and sessions.
  - No "logout-all" endpoint exists.
- **`PLAN.md`, other sections:**
  - Appendix A: both tables, `refresh_tokens.session_id` and migrations through 000073.
  - Appendix B: both DBSC endpoints, not in the OpenAPI document.
  - §19.1: the DBSC metric.
  - §21.2: retention rows for both tables.
- **`dev/deferred-features.md` §14.** Device binding is implemented by the plan. DPoP stays rejected, with its reason.
- **`dev/implementation-pitfalls.md`, AUTH-27 to AUTH-35.**
  - The six entries the plan lists:
    - never an empty 200;
    - single-use challenges with a resent proof;
    - status codes decide the browser session's fate;
    - `Clear-Site-Data` does not end a session;
    - registration finds its session from the challenge;
    - TLS even on localhost.
  - Three lessons from the implementation review:
    - the refresh cookie as a second credential for registration;
    - a refusal an unauthenticated party can trigger never ends the server session;
    - server misconfiguration answers 5xx.
  - The checklist, contents and totals are updated.
- **`dev/testing-pitfalls.md` §11.** An item on testing browser-protocol responses as the browser reads them.
- **The design spike.** A status line under "Recommendation" points at the plan's Status table.

## Checks

- A read-only spec review checked every behavioural statement against the code. It found four inaccurate statements and six wording points, all fixed before this commit:
  - Logout of an unconfirmed session does end it.
  - Only the user check ends a session at registration.
  - Key checks run before the lock.
  - The pitfall total is 179.
- No line-ending churn: `git diff --stat` matches `--ignore-cr-at-eol`.
- Docs only; no tests run.

## Left for the code review

Two code comments mention a "logout-all" that does not exist: `internal/api/auth.go` near line 615 and `internal/store/auth.go` near line 89.
