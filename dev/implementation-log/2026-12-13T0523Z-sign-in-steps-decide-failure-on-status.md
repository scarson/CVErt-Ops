# Sign-in steps decide failure on the response status

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Extends the empty-body fix for the sign-in restore (`2026-12-13T0519Z-sign-in-restore-empty-body-and-rejected-request.md`) to the other sign-in actions in the auth store.

## What was built

| Change | File | Description |
|---|---|---|
| Status decides | `web/src/stores/auth.ts` | `login`, `startMfaChallenge`, `verifyMfa` and `completeForcedPasswordChange` branch on `!response.ok` instead of `error`. openapi-fetch leaves `error` empty for a failure with an empty body. Before this change, such a failure made `startMfaChallenge` return `{ok: true}` (the email-code screen claimed a code was sent), sent `verifyMfa` and `completeForcedPasswordChange` into `finishSignIn` (which dropped the pending steps and showed "Sign-in could not be completed"), and sent `login` into `fetchMe`, with "Login failed" in place of the reason. `login` keeps its 401 → "Invalid email or password". |
| 401 means expired | `web/src/stores/auth.ts` | `stepFailure(response, error, fallback)` now takes the response. A wrong code (`invalid-code`) keeps the step. Any other 401 ends the sign-in with the expiry notice: the typed `pending-session-invalid`, an untyped 401, or a 401 with no body. `resumeSignIn` uses it too and no longer needs its own 401 branch. |
| Tests | `web/src/stores/__tests__/auth-client-responses.test.ts` | The real-client test file (renamed from `auth-resume-sign-in.test.ts`, as it now covers every sign-in action) gained the step and login cases. Unexpected requests, such as a user load or a token refresh, get an empty 401, so the tests can assert that only the action's own request was made. |
| Mock shapes | `web/src/stores/__tests__/auth.test.ts` | The three `login` mocks carry `ok`, because `login` reads it. |

## Decisions

- **Why an untyped 401 also expires the sign-in.** An empty-body 401 cannot come from our handlers, which always send a problem body, but could come from a proxy. An untyped 401 can: `POST /auth/change-password` answers "authentication required" (untyped) when the request carries neither an access token nor a pending cookie. That is what happens once the browser drops the expired 5-minute `mfa_pending_token` cookie. Until now that left the user on the forced-password step with the text "authentication required". The only 401 a step can recover from is a wrong code.

## Not changed (same empty-body pattern)

- `web/src/components/mfa/MfaEnrollment.vue` (calls the API itself, not through the store):
  - The email-OTP setup sets `started = !err`, so an empty-body failure shows the code form as if a code had been sent.
  - `confirm` checks `if (err)`, so an empty-body failure emits `enrolled` with no recovery codes: the user is told enrollment succeeded.
  - `setupTotp` checks `err || !data`, so it already treats an empty-body failure as a failure.
- `web/src/components/account/MfaSettingsCard.vue`: removing a method and regenerating recovery codes check `result.error`, so an empty-body failure closes the dialog as if it succeeded; regenerating shows an empty code list. `loadStatus` checks `error || !data` and is unaffected.
- `web/src/stores/auth.ts`:
  - `forgotPassword`, `resetPassword` and `verifyEmail` check `if (error)`, so an empty-body failure reports success.
  - `logout` also checks `if (error)`. An empty-body failure clears local auth state while the session cookies may still be valid.

## Quality checks

- Failed first, then passed: 13 real-client cases, all on assertions. They cover each step action with a 429 in two variants (`Content-Length: 0` and an empty text body), each step action with an empty-body 401, an untyped 401 from the forced password change, and `login` with both 429 variants and an empty-body 401. Controls passed before and after: a wrong-code 401 keeps the step, plus the earlier restore cases.
- Targeted run (`src/stores`, `LoginView.test.ts`, `src/components/auth`): 126 tests pass.
- `cd web && npm run test:unit`: 48 files, 662 tests pass.
- `cd web && npm run lint`: 0 warnings, 0 errors; no `--fix` changes.
- `cd web && npm run type-check`: pass.
