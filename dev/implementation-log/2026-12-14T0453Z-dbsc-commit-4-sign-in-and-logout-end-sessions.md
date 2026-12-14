# DBSC commit 4: sign-in and logout end browser sessions

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 7 (the execution table's commit 4), plus the fixes from group B's batch review (Tasks 3, 5 and 7).

## What was built

- **Every sign-in ends the session named by the access cookie it receives.**
  - The points that do this: password sign-in (pending and full branches), MFA verify, enrollment completion (TOTP and email OTP), forced password change in restricted mode, and the provider callbacks.
  - The three provider start routes (GitHub, Google, OIDC login) end it too, before redirecting to the provider, so the start request still carries the earlier session's cookie.
  - A store error answers 500. A sign-in that cannot end the earlier session would leave that session able to overwrite the new cookie later.
- **Logout ends the session before it responds.**
  - It identifies the session from the access token's `sid` and from the refresh token's row, and ends both when they differ.
  - A store error answers 500 without clearing cookies.
  - A logged-out refresh token presented later gets 401 with `auth.closed_session_refresh`. Before this commit it counted as theft and revoked every session of the user.
- **Removed:** `Store.CreateRefreshToken`, `Store.MarkRefreshTokenUsed` and the generated `MarkRefreshTokenUsed` query. Their tests moved per the plan.
- **Generated artifacts.** `openapi.json` and `web/src/lib/api/schema.d.ts` now carry the `access_token` cookie on login, logout and MFA verify.

## Decisions not in the plan (from review)

- **Cross-site provider starts do not end a session.** If `Sec-Fetch-Site` is present and is neither `same-origin` nor `none`, and the request carries an access cookie naming a session, the start ends nothing and redirects to the app.
  - Why: `SameSite=Lax` sends the access cookie on cross-site top-level GETs, so without the check any site could sign a user out by linking to a start route.
  - A cross-site start with no usable session cookie, such as an SSO portal link, proceeds as before.
  - The doc comment names the cases the check cannot stop: browsers that send no `Sec-Fetch-Site`, and links opened from desktop applications, which arrive as `none`.
- **A start that ends a session clears the auth cookies in its redirect.**
- **The OIDC start ends the session only after the provider configuration is built**, so an IdP discovery failure does not sign the user out. `oidcInitRedirect` takes `endEarlierSession` (true for login, false for account linking).

## Known limitation (recorded in the plan's risks)

A transient refresh failure while Chrome holds a sign-in or logout request leaves that request without the access cookie. A sign-in is still protected by Task 9's newer-session rule. A logout ends nothing, and the old session renews.

## Reviews

- **Spec reviews:** one each for Tasks 3, 5 and 7.
- **Group B batch review, three rounds:**
  - Round 1 ran three angles in parallel: correctness and concurrency; test quality; security plus the plan's weak spots. It found no critical issues and two important ones: the cross-site forced sign-out, and V4's test filter missing code that Task 7 changed. It also found test gaps, among them the email-OTP confirm, the provider callback, the pending-branch failure and other sessions left untouched. 16 fixes were applied.
  - Round 2 verified those fixes and found 4 minor points, all applied.
  - Round 3 was a fresh read.

## Verification

V4 was extended after review, because its `-run` filter missed many tests of the sign-in code this commit changes. It runs:
- build and vet;
- `./internal/store` and `./internal/secure`;
- the whole `./internal/api` package;
- golangci-lint;
- `npm run type-check`.
