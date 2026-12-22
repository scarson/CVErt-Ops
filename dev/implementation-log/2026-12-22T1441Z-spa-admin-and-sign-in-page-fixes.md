# SPA admin and sign-in page fixes

> **Date:** 2026-12-22
> **Branch:** `claude/spa-admin-view-fixes`

## What was built

| Feature | Files | Description |
|---|---|---|
| Delivery status filter | `internal/api/admin_deliveries.go`, `AdminDeliveriesView.vue` | Uses the statuses of the `notification_deliveries.status` constraint; the OpenAPI document publishes them as an enum. The page drops superseded answers, and its status filter and retry buttons have accessible names |
| Feed states | `web/src/lib/feedHealth.ts`, `AdminFeedsView.vue`, `AdminDashboardView.vue` | One rule names a feed healthy, failing, never synced or paused; the feed table stays mounted while it polls and never goes back to an older answer |
| Audit log | `AdminAuditLogView.vue` | Result column; Load More uses the applied filters. Here and on the deliveries page, a failed Load More keeps the loaded rows |
| System page | `AdminSystemView.vue` | Health checks go through the API client; each card shows its own error |
| Password reset request | `ForgotPasswordView.vue` | Error for a network failure, 429 and 5xx; one neutral message for the rest |
| Last sign-in step | `web/src/stores/auth.ts`, `LoginView.vue` | Completing it leaves the login page; a user who cannot be loaded gets a message, and the password form stays away while the next page loads |
| Page asked for | `web/src/lib/signInRedirect.ts`, `LoginView.vue`, `RegisterView.vue`, router | Kept through GitHub and Google sign-in and registration, and opened at once for a user who is already signed in |
| Shared session | `web/src/stores/auth.ts`, `web/src/main.ts` | Other tabs reload when the signed-in user changes |
| Copy buttons | `web/src/composables/useCopyText.ts`, `web/src/components/mfa/` | A copy the browser refuses is reported |

## Key implementation decisions

- **Session storage, not a server parameter, carries the page through a provider sign-in.** The server's
  callback stays free of a caller-supplied redirect target. The value goes only to `router.push` or a route's
  `redirect`, which resolve anything as a path of the app.
- **The login page forgets a remembered page unless it was opened by the server's redirect** (`continue` or
  `error` in the query), so an abandoned provider sign-in does not send a later one to its page.
  A password sign-in or registration forgets it too, because the browser's Back button can restore the login page
  without loading it again.
- **The system page decides by the body, not only by status 503.** The API client reports a request that got no
  answer as a 503 problem, and a proxy can send its own 503.
- **Paused feeds are left out of the dashboard's "healthy / enabled" figure** and counted on their own line.

- **The feed page compares each answer with the one on screen, not with the latest request.** Dropping every answer
  that a later poll has overtaken would leave the page empty when the server takes longer than the poll interval.

## Not done

- **The dashboard's organization and user counts still show "1" or "1+".** No endpoint returns a total. `GET /admin/orgs`
  and `GET /admin/users` would need a total in their answers, or the API a site-wide counts endpoint.

## Gotchas discovered

- **Vue drops what an unmounted component emits.** The step components emitted `complete` after the store had
  cleared the steps, which unmounts them, so nobody left the login page after a code. Tests with stubbed steps
  or a mocked store could not see it; `LoginView.routing.test.ts` uses the real ones.
- **openapi-fetch keeps the `fetch` it finds when the client module loads**, and Node's `Request` refuses a
  relative URL. `web/src/__tests__/apiServer.ts` handles both, so a spec can run the real client and its
  middleware; import it before anything that imports the client.
- **The client leaves `error` empty for a failure with an empty body.** Decide failure on `response.ok`.
