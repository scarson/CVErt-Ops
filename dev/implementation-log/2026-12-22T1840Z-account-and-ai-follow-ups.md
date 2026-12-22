# Account and AI follow-ups

Corrections to account handling, MFA sign-in and the AI endpoints. PLAN.md §7.1, §7.4 and
§13 state the resulting rules.

## What was built

| Item | Where | Notes |
|------|-------|-------|
| Disabling an account | `internal/store/admin_user.go`, `internal/store/auth.go` (`revokeDevicesAndResetLinks`), `internal/store/password_reset.go` | Clears remembered devices and unexpired reset links in the same transaction. A reset link is not stored for a disabled account. |
| Lockout expiry | `internal/store/queries/auth.sql` (`ClearLoginLock`), `internal/api/lockout.go` | The counter is reset only while `locked_at` is the lock that the request read. |
| Lockout and the connection | `internal/api/lockout.go` (`lockoutContext`) | The store calls keep the request's values, not its cancellation, and have 5 seconds. |
| Enrolment step | `internal/api/auth_mfa.go` (`enrollingSessionUser`) | Ends with the user's first MFA method. |
| MFA sign-in | `internal/store/mfa_sign_in.go` (`AcceptMFACode`), `internal/api/auth_mfa.go` | The code, the session and its refresh token are one transaction. Tokens are signed before it. |
| Adding an MFA method | `internal/api/auth_mfa.go` (`reauthenticateToAddMethod`), `MfaEnrollment.vue`, `MfaSettingsCard.vue` | Asks for the current password under the rules of removal. An enrolment that a sign-in requires does not. |
| Adding an MFA method without a password | `internal/store/browser_session.go` (`GetSignInState`), `internal/api/auth_mfa.go`, the same two components | An account without a password must have signed in at most 10 minutes ago. The app offers to sign out and in again. |
| Account page | `MfaSettingsCard.vue`, `MfaEnrollment.vue`, `RecoveryCodesDisplay.vue`, `PasswordConfirmDialog.vue` | Focus follows the steps. The dialog clears the password when it closes. |
| Search text limit | `internal/api/ai.go` | 1,000 characters, as for a saved search. |
| Token counts | `internal/store/ai.go` (`tokenCount`) | Zero is stored as zero. |
| Cache key | `internal/api/ai.go` (`aiCacheHash`) | Covers the model's name. |
| Failing generated query | `internal/api/ai.go` (`forgetAIAnswer`), `internal/store/queries/ai_cache.sql` (`DeleteAICache`) | Removed from the cache. |
| Client disconnects during an LLM call | `internal/api/ai.go` (`llmCallContext`) | The call goes on for at most `GEMINI_TIMEOUT`, at most 8 at a time without a client. |

## Key implementation decisions

- **The MFA code's row is locked first**, then the session, the tokens and the user, which keeps the
  order documented in `internal/store/browser_session.go`. No other transaction waits for a code's row
  while it holds a session or token row.
- **Storing a reset link locks the user row.** Without it, a request that read the account as enabled
  could store its link after the disable had cleared the others.
- **A recent sign-in is the age of the browser session**, `created_at`, which only the insert at a full
  sign-in writes. The insert takes the earlier of the server's and the database's time, so a server
  clock that runs ahead does not lengthen the 10 minutes.
- **The password and the session are read in one statement** (`GetSignInState`), so the choice between the
  two rules belongs to one moment. An account with a password then goes the usual way. Setting a
  password increments `token_version`, which ends a set-up in progress.
- **The confirm step does not check the age.** It needs the enrollment token or the emailed code, which
  only a set-up gives and which expire within minutes.
- **The enrolment check asks whether the user has a method**, not which sign-in enrolled it. If storing the
  session fails after a confirm, the retry gets 401 and the user signs in with the method just enrolled.
- **The model is hashed into `ai_cache.input_hash`**, so no migration is needed. The request log keeps
  the hash of the input alone, because it has a column for the model.
- **The cache delete names the answer.** A concurrent request can have replaced it with a good one.
- **The LLM call stays in the handler's goroutine.** `http.Server.Shutdown` waits for it, and
  `backgroundWork` would refuse it during a shutdown.
- **A slot is taken only when the client goes.** Requests with a client are not limited by it. Without
  a free slot the call is cancelled and refunded.
- **A search whose client has gone is logged as a success.** Its answer is charged and cached; only the
  query is not run.

## Gotchas discovered

- `context.AfterFunc` runs its function in its own goroutine. The function returned by
  `llmCallContext` waits for it, so that the slot is free when the handler returns.
- A request context that ends also stops the database query of a search. That is not a failure of the
  generated query, so it does not remove the cached answer.
- `jsonb` equality ignores key order and spacing, so `DeleteAICache` can compare the LLM's own text with
  the stored value.

- A focused control that a step removes leaves focus on `<body>`. The step that replaces it takes focus.

## Quality checks

- `go build ./...`, `go vet` and `golangci-lint` on the changed packages: clean.
- The MFA, lockout, password reset, session and AI tests of `internal/api` and `internal/store`: pass.
- Web app: lint, type check and unit tests pass. The account page and the enrolment step were used in
  Chromium against a local server.
- The code was broken in forty-one places, one at a time. A test failed for each, except the branch that only
  skips an error log line when a user is disabled during a reset request.
- The whole `internal/api` and `internal/store` packages run in CI.
