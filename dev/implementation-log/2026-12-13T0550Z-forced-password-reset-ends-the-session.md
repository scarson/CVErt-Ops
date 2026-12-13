# A forced password reset ends the session for a new sign-in

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Fixes a regression a Codex review found. Commit 4adfbe4d made `POST /auth/change-password` refuse an access token whose `token_version` is stale (`accessTokenAccountActive`). The SPA still sent a user whose password an administrator had reset to the Account page's change-password form. That form uses the old session, which the reset had made stale, so the user was stuck there with an authentication error.

## What was built

| Change | File | Description |
|---|---|---|
| End the session | `web/src/stores/auth.ts` | `endSessionForPasswordReset()` calls `logout()` and clears local state even when logout fails. It sets `sessionChecked`, so the redirect does not load the user again. It sets the login-page notice "An administrator requires a new password. Sign in to set one." |
| Guard | `web/src/router/index.ts` | After loading the user, a user with `force_password_reset` has the session ended; the existing unauthenticated check then sends them to `/login?redirect=<target>`. The redirect to the Account page is removed. |
| 403 handler | `web/src/router/index.ts`, `web/src/main.ts` | `handlePasswordChangeRequired(router)` ends the session and goes to the login page with the current path as `redirect`. `main.ts` registers it with `setPasswordChangeRequiredHandler`, in place of reloading the user and going to the Account page. |
| Account page | `web/src/views/AccountView.vue` | The forced-reset alert, and the hiding of the two-factor card, are removed. Nothing can reach the page with the flag any more (see Decisions). |

A new sign-in gives the `password_reset` step, which the login page's step UI already handles.

## Decisions

- **Every forced reset makes the session stale.** The only write that sets `force_password_reset = true` is the `AdminForcePasswordReset` query. Its only caller is `Server.forcePasswordReset` (`internal/api/admin_mfa.go`), which then always increments `token_version` and deletes remember-device tokens. The org-admin handler (`adminForcePasswordResetHandler`) and the site-admin handler (`adminResetPasswordHandler`) both use it. No INSERT, migration or other path sets the flag. The flag and the increment are separate statements; if the increment failed after the flag was set, the session would still be valid. Ending it and signing in again works in that case too.
- **The Account page's forced-reset branch is unreachable.**
  - The store's user gets the flag only from `/auth/me`.
  - The guard ends the session as soon as `/auth/me` reports the flag.
  - `login` and `finishSignIn` cannot receive full tokens while the flag is set, because the flag adds the `password_reset` step.
  - `CreateOrgView` and `InvitationView` reload the user only after a request that a flagged session cannot make: the server answers 403, and the handler ends the session.
- **Tests changed:**
  - `guards.test.ts`: the `it.each` that expected a redirect to `account` for `/cves`, `/create-org` and `/admin/dashboard` is replaced by the forced-reset tests below.
  - `AccountView.test.ts`: the test "shows only the password change when a new password is required" is removed with the behaviour it tested.

## Quality checks

- 7 tests failed first, then passed:
  - The guard ends the session for a flagged user already in the store, from `/cves`, `/create-org`, `/admin/dashboard` and `/settings/account`: logout is called, the route is `login` with the target as `redirect`, the user is signed out, and the notice is set.
  - A page load whose `/auth/me` reports the flag gets the same result.
  - When logout fails (503), the session still ends locally, and `/auth/me` and logout are each called only once.
  - `handlePasswordChangeRequired` for a user loaded before the reset gets the same result.
- A control test passed before and after: a user without the flag stays on `/cves`, logout is not called, and no notice is set.
- Targeted run (`src/router`, `src/stores`, `AccountView.test.ts`, `LoginView.test.ts`): 135 tests pass.
- `cd web && npm run test:unit`: 48 files, 666 tests pass.
- `cd web && npm run lint`: 0 warnings, 0 errors; no `--fix` changes.
- `cd web && npm run type-check`: pass.
