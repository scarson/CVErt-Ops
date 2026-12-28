# Defects of the web UI found by walking through it

> **Date:** 2026-12-25
> **Branch:** `claude/web-flow-defects`

## What was built

| Feature | Files | Description |
|---|---|---|
| Messages that follow the field | `web/src/composables/useFormSave.ts`, `useCheckedMessage.ts`, `useQueryForm.ts`, the report, channel, single sign-on, alert rule, saved search and password forms | A message of the form's own check goes when the field becomes valid, and changes while the field is corrected |
| No sideways scrolling at 375 px | `CveSourceComparison.vue`, `AdminDeliveriesView.vue`, `AdminSystemView.vue`, `MembersView.vue`, `GroupsView.vue`, `WatchlistListView.vue`, `WatchlistDetailView.vue`, `WatchlistPicker.vue` | The source tabs, the health checks and the heading rows wrap, and a long watchlist name breaks |
| Where a new user lands | `RegisterView.vue` | The app; the router's guard sends a user without an organization to creating one |
| Failed tries | `DeliveryLog.vue`, `AdminDeliveriesView.vue`, `internal/api/deliveries.go`, `internal/store/admin_delivery.go` | The column's name and the API's description of `attempt_count` say what is counted |
| Layout | `AppSidebar.vue`, `AdminOrgsView.vue`, `SSOSettingsView.vue`, `SCIMSettingsView.vue`, `AccountView.vue` | The mobile menu's close button is beside the organization switcher, the tier select shows "Enterprise", and the pages start at the left edge |
| Another verification email | `VerifyEmailView.vue` | A signed-in user asks for it on the page; the page names the address, since the link can be another account's; a signed-out user logs in first and comes back |
| The password rule | `web/src/lib/password.ts`, `RegisterView.vue`, `ResetPasswordView.vue` | Both pages use the shared check, which counts characters like the server. The register page shows the message at the password, and the server's reason for a refusal |
| Names of things | `CreateOrgView.vue`, `AdminDeliveriesView.vue` | The create organization page has an `h1`, and the admin column with the kind of a delivery is called "Kind" |

## Key implementation decisions

- **A server's refusal stays until the next save.** Only the server can tell whether a name is still in use. `useFormSave` changes a message only while it is the one its own check gave.
- **`passes(check)` is how a form checks its fields.** It shows the messages, focuses the first field with one, and keeps the messages in step. `useQueryForm` (alert rules and saved searches) uses it for the name; the query editor keeps its own errors.
- **`attempt_count` keeps its meaning.** Only a failed try adds to it, and sending a delivery again sets it to 0, so the label changed and not the count.
- **The admin deliveries name the kind, not the channel.** `GET /admin/deliveries` returns the channel's ID and no name.
- **The account page does not offer the verification email.** `GET /auth/me` does not say whether the address is verified.

## Gotchas discovered

- **No user can get the light theme.** `web/index.html` sets `class="dark"` and nothing changes it. To look at the light theme, remove the class in the browser; emulating the color scheme has no effect.
- **`POST /auth/resend-verification` answers "Verification email sent." without SMTP too.** With `SMTP_HOST` empty the server makes the token and sends nothing. With the default host and no mail server there, the request fails and the page says so.

## Quality checks

- **Web:** 2531 tests pass; lint, type-check and build pass
- **Go:** build, vet and golangci-lint of the changed packages pass, and the guards of the OpenAPI document and the generated client
- **Browser:** 37 routes at 1280 and 375 px in both themes, also with names of 130 and more characters without a space and with many rows: none scrolls sideways, no select cuts off its value
