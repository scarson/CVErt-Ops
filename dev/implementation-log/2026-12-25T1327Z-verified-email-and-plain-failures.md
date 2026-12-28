# Verified email on the account page, and plain answers when a mail or page fails

> **Date:** 2026-12-25
> **Branch:** `claude/verified-email`

## What was built

| Feature | Files | Description |
|---|---|---|
| Verified email | `internal/api/auth.go`, `oauth_github.go`, `oauth_google.go`, `internal/store/auth.go`, `queries/auth.sql`, `queries/email_verification.sql` | `GET /auth/me` returns `email_verified`; a sign-up through GitHub or Google sets it; another address clears it (next row) |
| Address change | `internal/store/auth.go` (`setUserEmail`), `email_verification.go` (`VerifyEmail`, `SetEmailVerified`), `internal/api/auth_email_verification.go`, `auth_password_reset.go`, `auth_mfa.go` | One function changes an address: the account is unverified, and links and codes mailed before the change end. Links and codes are mailed to the address that the account has once they are stored |
| Email card | `web/src/components/account/EmailCard.vue`, `SendVerificationEmail.vue`, `AccountView.vue`, `VerifyEmailView.vue` | The account page shows the state and sends the verification email with the component of the verify-email page |
| Mail that cannot be sent | `internal/api/smtp_config.go`, `auth_email_verification.go`, `auth_mfa.go` | 503 with a plain text when no mail server is configured; a code that could not be sent is a 500 with a text for the user |
| Ended session | members, groups, watchlist, CVE and admin pages, `GroupMembersDialog.vue` | They show the reason of a failure, as the forms do |
| Refusals in words | `web/src/lib/api/problems.ts` | "forbidden" becomes "You do not have permission to do this."; "not found" gives the page's own text |
| Toasts | `web/src/components/ui/sonner/Sonner.vue` | They lie over the page, with the library's style sheet, for ten seconds |
| Unreadable `/auth/me` answer | `web/src/stores/auth.ts` | Login and registration report a failed login |

## Key implementation decisions

- **Every change of an address goes through `setUserEmail`.** It locks the user's row first, as storing and using a link do, so of two at the same moment one comes first. `UpdateUserEmail` and `UpdateUserProfile` call it, and no other query writes `users.email` of an existing account.
- **`SetEmailVerified` takes the address that was shown to be the user's** and does nothing when the account has another. `VerifyEmail` uses the link and sets the state in one transaction.
- **The senders read the address after they store the link or code** (`addressToMail`). A change before that is seen by the read; a change after it ends the link.
- **Which accounts are verified** is in PLAN.md §7.1. An existing account that signed up through GitHub or Google stays unverified until its user opens a verification link: there are no users outside testing, so there is no backfill.
- **The mail server check comes before the link or code is stored**, so a refusal does not use up the hourly limit. An address that is already verified gets its answer without a mail server.
- **Registration and forgot-password do not use the check.** A registration succeeds without its email, and forgot-password answers the same for every address.
- **The pages use `problemMessage`, not a text of their own for a 401.** A lost connection and a refused role are explained too. The fixed "Failed to ..." text stays for a failure without a reason, such as the server's "internal error".
- **The email card asks for the user again** when it opens unverified and after each answer, because the link is mostly opened in another tab. It moves the focus only when it was on the button that disappears, and announces the state through `aria-live`.
- **`fetchMe` keeps the organization of the tab.** It reads the stored choice only when the tab has none, because another tab can have stored its own.

## Gotchas discovered

- **`vue-sonner` 2 needs `import "vue-sonner/style.css"`.** Without it the toasts are in the document but below the visible page, and jsdom tests of their text pass. `src/__tests__/toasts.test.ts` checks the position; `vite.config.ts` has Vitest process that style sheet.
- **An empty `SMTP_HOST` in the environment means `localhost`**, because the setting has a default. Only `SMTP_HOST=` in the reloaded secrets file gives a server without a mail server. With the default and nothing listening there, the send fails, and the pages say that the email could not be sent.
- **Test servers of the MFA tests have no mail server.** A test that asks for an emailed code calls `useSharedSMTP(t, srv)`.
- **The server gives one text for any failure of its own, "internal error"**, and the pages do not show it. A spec that answers 500 with another detail tests a case that does not occur. `problemResponse(500)` in `web/src/__tests__/apiServer.ts` carries "internal error".

## Quality checks

- **Go:** build, vet, golangci-lint of `internal/api` and `internal/store`; the tests of address changes, verification, MFA, provider sign-in, SCIM users, invitations and mail limits; the guards of the OpenAPI document, the key scopes and the generated client
- **Web:** 2801 tests, lint, type-check and build pass
- **Deliberate breaks:** 50, each caught by a test
- **Browser:** Chromium at 1280 and 375 px against a real server with and without a mail server, and with the session ended on 13 pages
