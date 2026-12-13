# SPA sign-in restore: review fixes

> **Date:** 2026-12-13
> **Branch:** `claude/federated-mfa-2eb276`
> **Plan:** MFA for federated sign-in (PLAN.md §7.2, §7.4). Follow-up to `2026-12-13T0458Z-spa-restores-pending-sign-in-after-provider-redirect.md` (the login page restores a pending sign-in from `GET /auth/sign-in-state`), after code review.

## What was built

| Change | File | Description |
|---|---|---|
| One expiry result | `web/src/stores/auth.ts` | `expiredSignIn()` calls `expireSignIn()` and returns `{ok: false, problemType: PROBLEM_PENDING_SESSION_INVALID, error: SIGN_IN_EXPIRED_NOTICE}`. `stepFailure` and both expiry branches of `resumeSignIn` (any 401, empty pending list) use it, so an untyped 401 and an empty list now also report the pending-session-invalid problem type. |
| One pending setter | `web/src/stores/auth.ts` | `setPendingSignIn(pending, methods, email)` sets `pendingSteps`, `mfaMethods` (`methods ?? []`) and `signInEmail`; `login` and `resumeSignIn` use it. |
| Branch on the type | `web/src/views/LoginView.vue` | The view shows a resume failure as an alert unless `result.problemType` is pending-session-invalid, as `MfaChallengeStep.vue` does, in place of reading `auth.signInNotice`. The view's local function is now `restorePendingSignIn`, so it no longer shares the store action's name. |
| No form flash | `web/src/views/LoginView.vue` | `resuming` starts as `route.query.continue === '1'`, so the email and password inputs are absent on the first render of a resume. |
| Announced notice | `web/src/views/LoginView.vue` | One `role="status"` region sits in the card header, which is rendered in both the resuming and the form state. Its text changes from "Continuing sign-in..." to the expiry notice, so screen readers announce it; before, the notice was inserted together with its element. The notice is now centred under the title instead of left-aligned above the form. The separate resuming `CardContent` is gone. |

## Decisions

- **Header, not a wrapper around the form.** Wrapping the form block in a new element would have meant re-indenting about 45 lines by hand (the file is not prettier-clean, so prettier would also reformat unrelated lines). The card header is already rendered in both states. Its grid defines two rows, so the empty region adds no space.
- **Not covered:** a step that expires (for example a wrong-session 401 from MFA verify) still replaces the step with the header and the notice together, so that notice is inserted with its element. Fixing it needs a status region that persists across the step and form states.

## Quality checks

- Failed first, then passed: the store's untyped-401 and empty-list cases (problem type), the first-render check with `?continue=1`, and the check that the status element is the same DOM node before and after the expiry text appears. The new `it.each` for unrecognised `continue` and `error` values (no sign-in-state call, no alert, `router.replace` with the remaining query) passed at once; it adds coverage of behaviour that did not change.
- `LoginView.test.ts` builds the route query per test with only the keys it sets, so replaced-query assertions compare exact keys.
- `cd web && npm run test:unit`: 47 files, 640 tests pass.
- `cd web && npm run lint`: 0 warnings, 0 errors; no `--fix` changes.
- `cd web && npm run type-check`: pass.
