# SPA restores a pending sign-in after a provider redirect

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). After GitHub, Google or SSO sign-in, the server redirects to `/login?continue=1` when steps remain, or to `/login?error=account_disabled` for a disabled account. The SPA must restore the steps from `GET /api/v1/auth/sign-in-state`, because the pending token is an HttpOnly cookie.

## What was built

| Change | File | Description |
|---|---|---|
| Store action | `web/src/stores/auth.ts` | `resumeSignIn()` calls `GET /auth/sign-in-state`. On success it sets `pendingSteps`, `mfaMethods` (`methods ?? []`) and `signInEmail`, clears `signInNotice`, and returns `{ok: true}`. A 401, or a 200 with no pending steps, calls the existing `expireSignIn()` (password form with "Your sign-in session expired. Sign in again."). Other errors go through `stepFailure` with the fallback "Could not continue sign-in". |
| No refresh on 401 | `web/src/lib/api/client.ts` | `/auth/sign-in-state` is in `NO_REFRESH_PATHS`: its 401 means the pending sign-in is gone, and a token refresh cannot fix that. |
| Login page | `web/src/views/LoginView.vue` | On mount, together with the provider-button request: `continue=1` calls `auth.resumeSignIn()` and shows "Continuing sign-in..." in place of the form while it runs; `error=account_disabled` shows "This account is disabled." as an alert above the form. Afterwards `continue` and `error` are removed with `router.replace`, other query parameters (such as `redirect`) are kept. A failure other than expiry shows the store's message in the same alert. Submitting the password form clears that alert. The step components needed no change: they render from `pendingSteps[0]` and read `signInEmail` and `mfaMethods` from the store. |

## Decisions

- **Any 401 expires the sign-in**, typed or not. The endpoint answers every refusal with 401 `pending-session-invalid`, so the status alone is enough, and an untyped 401 would mean the same thing.
- **Unknown `error` values** are removed from the URL without a message. The backend sends only `account_disabled`.
- **Loading state.** Without it the password form would show for the duration of the request after a provider redirect, and a user could start typing into it.

## Quality checks

- New tests failed first (14, plus one more for clearing the alert), then passed. Store: restore with and without methods, typed and untyped 401, empty pending list, 429 with server detail. View: `?continue=1` shows the first step and replaces the URL keeping `redirect`; the loading state hides the form; the real email-code challenge shows the restored email; the real forced-password step's hidden username field holds it; a 401 shows the form, the expiry notice and the provider buttons; a 429 shows its detail; `?error=account_disabled` shows the message and replaces the URL; neither parameter calls neither the endpoint nor `router.replace`. Client: no refresh attempt on a 401 from `/auth/sign-in-state`.
- `cd web && npm run test:unit`: 47 files, 635 tests pass.
- `cd web && npm run lint`: 0 warnings, 0 errors.
- `cd web && npm run type-check`: pass.
