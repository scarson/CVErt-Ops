# Sign-in restore: empty-body failures and rejected requests

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Fixes two bugs a Codex review found in the SPA's restore of a pending sign-in after a GitHub, Google or SSO redirect (`2026-12-13T0458Z-spa-restores-pending-sign-in-after-provider-redirect.md`).

## What was built

| Change | File | Description |
|---|---|---|
| Status decides | `web/src/stores/auth.ts` | `resumeSignIn` branches on `response.ok`, not on `error`. openapi-fetch 0.17.0 returns `error: undefined` for a failed response with `Content-Length: 0`, and `error: ''` for one with an empty text body (`node_modules/openapi-fetch/dist/index.mjs`, the response-parsing block). An empty-body 429 or 503 therefore reached the empty-pending-list branch and showed "Your sign-in session expired." Now only a 401, or a 200 with no pending steps, means expired; any other failed status is a failure with the problem detail, or "Could not continue sign-in" when there is none. |
| Rejected request | `web/src/views/LoginView.vue` | `restorePendingSignIn` catches a rejection (for example a 200 whose body is not JSON) and shows "Could not continue sign-in" in the redirect-error alert. `handleRedirectQuery` removes `continue` and `error` from the URL in `finally`, so a reload does not repeat the restore. |
| Real-client tests | `web/src/stores/__tests__/auth-resume-sign-in.test.ts` | New file. Runs the store against the real API client with `globalThis.fetch` stubbed before the client module loads. Node's `Request` rejects the client's relative URL `/api/v1/...`, so the file also installs a `Request` subclass that resolves relative URLs against `http://localhost`. |
| Test response shapes | `web/src/stores/__tests__/auth-sign-in.test.ts`, `web/src/views/__tests__/LoginView.test.ts` | The client-level mocks now carry `ok` in their `response`, because the store reads it. |

## Decisions

- **Other step actions have the same gap; not fixed here.** They decide on `error` too, and no one-line shared change fixes them:
  - `startMfaChallenge`: an empty-body failure returns `{ok: true}`, so the email-code screen says a code was sent when none was.
  - `verifyMfa` and `completeForcedPasswordChange`: an empty-body failure reaches `advanceSignIn(undefined)`, which calls `finishSignIn`. That clears the pending steps and fails `fetchMe`, so the user is sent back to the password form with "Sign-in could not be completed. Sign in again."
  - `login`: an empty-body failure falls through to `fetchMe`, which fails, and the view shows "Login failed" without the server's reason.
  - The fix is either `if (!response.ok)` at each of the four call sites, or one client middleware that turns an empty-body failure into a problem response (as `networkErrorMiddleware` does for a failed fetch).

## Quality checks

- Failed first, then passed: four real-client cases (429 and 503, each with `Content-Length: 0` and with an empty text body) reported the sign-in as expired. Three control cases passed before and after: a JSON 200, a 429 with a problem body, an empty-body 401. In the view test, a rejected restore request first left no alert and an unhandled rejection.
- Targeted files (`LoginView.test.ts`, `auth-sign-in.test.ts`, `auth-resume-sign-in.test.ts`): 66 tests pass.
- `cd web && npm run test:unit`: 48 files, 648 tests pass.
- `cd web && npm run lint`: 0 warnings, 0 errors; no `--fix` changes.
- `cd web && npm run type-check`: pass.
