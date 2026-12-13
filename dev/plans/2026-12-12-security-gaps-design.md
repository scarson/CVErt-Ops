# Security gaps from the PLAN.md review: proposed fixes

Date: 2026-12-12. Branch: `fix/plan-security-gaps`, from `dev` at `a8ed5a32`.

The 2026-11-14 review of `PLAN.md` (scarson/CVErt-Ops#256) recorded gaps between the design and the code, listed under "Open work" in PLAN.md §18. Six of them are security issues. This document confirms each one against the code on `dev` at `a8ed5a32` and proposes a fix or a decision.

Summary:

| # | Gap | Still present on dev? | Proposal |
|---|---|---|---|
| 1 | GitHub, Google and OIDC sign-in issue full tokens with no MFA step | Yes | Fix |
| 2 | Webhook signing secrets stored as plaintext | Yes | Fix |
| 3 | Refresh-token reuse inside the 60-second grace window does not revoke the session | Yes | Decision for Sam; a related race fix is proposed |
| 4 | Watchlist, alert rule and report ownership not enforced | Yes; the tables have no owner column | Decision for Sam |
| 5 | `rotate-encryption-key` does not re-encrypt TOTP secrets | Yes | Fix |
| 6 | No Content-Security-Policy; no HSTS | Yes; `docker/Caddyfile` wrongly says Caddy adds HSTS automatically | Fix |

All fixes follow TDD (failing test first). Tests that need the database use `testutil.NewTestDB`.

## Decisions

The fixes contain choices that change behaviour. Each is listed here with the recommendation. **Implementation proceeds on the recommendation for the first four**, because each is reversible before the PR that carries it merges and none blocks the others. Sam can override any of them; the PR descriptions name them. The last two are not implemented until Sam decides.

| Decision | Recommendation | Affects | Implemented before Sam answers? |
|---|---|---|---|
| Org SSO sign-in applies app MFA, rather than trusting the identity provider | Apply app MFA | §1 | Yes |
| The remember-device cookie also skips the MFA challenge on GitHub, Google and SSO sign-in | Yes: widen the cookie path to `/api/v1/auth` | §1 | Yes |
| `SSO_ENCRYPTION_KEY` becomes required for `serve` and `worker` | Required | §2, §5 | Yes |
| The webhook migration drops existing plaintext secrets (development data only), so existing webhook channels need a secret rotation | Drop them | §2 | Yes |
| Refresh-token reuse inside the grace window with no usable replacement: 401 without revoking (as built) or revoke all sessions (original design) | Keep as built | §3 | No: only the race fix proceeds |
| Watchlists, alert rules and reports: shared editing by any member (as built) or per-user ownership | Shared editing | §4 | No |

Release order: §2 and §5 ship in one PR, so every encrypted column `rotate-encryption-key` must cover is covered from the first release that has it. §1, §3 (race fix) and §6 are independent of each other and of §2/§5.

---

## 1. MFA for federated sign-in (PLAN.md §7.2, §7.4)

### What the code does

- `githubCallbackHandler` (`internal/api/oauth_github.go`) and `googleCallbackHandler` (`internal/api/oauth_google.go`) look up the user by provider ID. If there is none, and `REGISTRATION_MODE` is `open`, they create the user. They upsert the identity, issue an access token and a refresh token as cookies, and redirect to `FRONTEND_URL`.
- `oidcCallbackHandler` (`internal/api/oauth_oidc.go`) resolves the user only through an identity that was linked earlier (`oidcLinkCallbackHandler`); it never creates users (PLAN.md §7.2). It issues tokens and answers `200` with `{"user_id": ...}` JSON in place of a redirect.
- None of the three checks `UserHasMFACredentials`, the MFA mandates (`UserMFARequired`), the remember-device cookie, or `force_password_reset`.
- Password sign-in (`loginHandler`, `internal/api/auth.go` lines 392–513) computes pending steps (`mfa_challenge`, `password_reset`, `mfa_enrollment_required`). If there are any, it sets an `mfa_pending_token` cookie (`MFA_PENDING_TOKEN_TTL`, 5 minutes), sends expiring `Set-Cookie` headers for the full-session cookies (`clearAuthCookies`), and returns `{pending, methods}` in the response body. The SPA (`web/src/stores/auth.ts`) holds `pendingSteps` in memory from that body. It cannot read the pending cookie, which is HttpOnly.

Effect: a user with TOTP enrolled, or under an MFA mandate, can sign in with GitHub, Google or SSO and skip MFA.

### Proposed fix

1. **Shared code starts after account resolution.** Each callback keeps its own provider-specific part unchanged: state and nonce checks, code exchange, profile fetch, user lookup, user creation for GitHub and Google, identity upsert for GitHub and Google, the linked-identity requirement for OIDC. The shared code starts with a resolved `*generated.User`.

2. **Extract the step computation** from `loginHandler`:

   ```go
   // signInSteps returns the steps a user must complete before full tokens are issued.
   func (srv *Server) signInSteps(ctx context.Context, user *generated.User, deviceToken string) (pending, methods []string, err error)
   ```

   It keeps the current order and rules: `mfa_challenge` if the user has MFA credentials and no valid remember-device token; `password_reset` if `force_password_reset`; `mfa_enrollment_required` if the user has no MFA credentials and a mandate applies. The security event for a used remember-device token moves with it.

   `password_reset` and accounts with no password: an admin cannot force a reset on an account without a password (`internal/api/admin_mfa.go` refuses it), and no store query clears `password_hash`, so `force_password_reset` is set only on accounts that have one. The rule is therefore the same for every path: the step is added when the flag is set. A user who has a password, signs in with GitHub, and is forced to reset it gets the step. Otherwise the compromised password would stay valid. A test pins the invariant at the admin endpoint (forced reset refused for a passwordless account), so the sign-in code needs no special case.

3. **Extract the token issue.** Move "issue the pending token, or issue full tokens" into one method that returns the `Set-Cookie` values and the pending list. `loginHandler` and the three callbacks call it. Lockout is unchanged: password sign-in resets the lockout counter only when no `mfa_challenge` remains; the callbacks do not touch the counter, because no password was tried. `mfaVerifyHandler` keys lockout by the user's email, so MFA failures after federated sign-in count against the same counter.

4. **Remember-device cookie path.** `rememberDeviceCookie` (`internal/api/auth_mfa.go`) sets `Path=/api/v1/auth/login`, so a browser does not send the cookie to `/api/v1/auth/oauth/github/callback`, `/api/v1/auth/oauth/google/callback` or `/api/v1/auth/oidc/callback`. Change the path to `/api/v1/auth`. It is still not sent to any route outside sign-in. The logout path that expires the cookie, if any, uses the same path. Cookies issued with the old path are dev-tester data and simply stop matching.

5. **Redirect target.** Build URLs from `FRONTEND_URL` with `url.JoinPath`, never by concatenation: `FRONTEND_URL` defaults to `/` (`internal/config/config.go`), and `"/" + "/login"` gives `//login`, a network-path reference to a host named `login`. One helper, `frontendURL(path string, query url.Values) string`, is used by every callback. Tests assert the exact `Location` for `FRONTEND_URL` = `/`, `https://app.example.com` and `https://app.example.com/base/`.

6. **Callbacks with pending steps** set the pending cookie, expire the full-session cookies, and redirect `302` to the frontend's `/login?continue=1`. The URL carries no step names and no token. Without pending steps, the GitHub and Google callbacks behave as today (full tokens, redirect to the frontend root, through the helper).

7. **New endpoint: `GET /api/v1/auth/sign-in-state`.** It reads the `mfa_pending_token` cookie, validates it as the MFA endpoints do (signature, expiry, `token_version` against the user row), and returns `{pending, methods}` from its claims. It answers `401` with `urn:cvert:error:pending-session-invalid` (`problemTypePendingSessionInvalid`) when the cookie is missing, invalid or expired. It uses `authRateLimit` like the other sign-in routes, is declared in the OpenAPI spec, and is added to PLAN.md Appendix B.

8. **SPA.** On `LoginView` mount, if the query holds `continue=1`, the auth store calls `GET /auth/sign-in-state`; on success it sets `pendingSteps` and the methods, so the existing step components take over. On `401` it shows the sign-in form with "Your sign-in expired. Sign in again." The query parameter is removed with `router.replace`.

9. **OIDC callback** redirects through the helper, like GitHub and Google: to the frontend root on success, to `/login?continue=1` when steps are pending. Its JSON answer ends a browser on a raw JSON page, and the SPA has no SSO button yet, so nothing depends on it. Its tests change from `200` JSON to `302`.

10. **Security events.** The callbacks write `EventAuthLoginSuccess` (with `pending` details when steps remain), as `loginHandler` does. Today they write none.

### Tests

Integration tests use the existing provider fixtures (`internal/api/oauth_github_test.go` serves a simulated GitHub API with `httptest`; Google and OIDC tests do the same). They are integration tests of our handlers against recorded provider behaviour, not end-to-end tests, and are named that way.

- Per callback (GitHub, Google, OIDC): a user with TOTP → `302` to the exact `/login?continue=1` URL, pending cookie set, and expiring `Set-Cookie` headers for `access_token` and `refresh_token` with the paths `clearAuthCookies` uses (follow `internal/api/auth_session_test.go`); a user with no MFA and no mandate → full tokens as today; a user under an org `mfa_required_all` mandate → `mfa_enrollment_required`; a valid remember-device token → full tokens; forced reset → `password_reset`.
- Remember-device cookie: sent through a standards-following cookie jar (`net/http/cookiejar`) from a password sign-in that set it, then to a callback URL; the callback must receive it. This tests the path, which a test that sets the cookie by hand would not.
- Redirect helper: the three `FRONTEND_URL` shapes above.
- `sign-in-state`: valid cookie, missing cookie, expired cookie, cookie after a `token_version` increment.
- Flow test: GitHub callback for a TOTP user, then `sign-in-state`, then `mfa/verify` with a valid code → full tokens.
- Admin endpoint: forced reset on a passwordless account is refused (pins the invariant in point 2).
- `loginHandler` tests pass unchanged.
- SPA unit tests: `LoginView` with `?continue=1` loads the steps; with a `401` it shows the form and the message.
- Not automated: a sign-in through the real GitHub and Google providers needs their credentials. The PR says so; Sam checks it by hand if he wants it checked.

---

## 2. Encrypt webhook signing secrets at rest (PLAN.md §11.3)

### What the code does

`notification_channels.signing_secret` and `signing_secret_secondary` are `TEXT` (migration `000017`). The store generates the secret (`generateSigningSecret`, 32 random bytes as hex) on create and on rotate; only `webhook` channels get one. Readers:

- `GetNotificationChannelForDelivery` → `notify.ChannelWebhookConfig` → the delivery worker (`internal/notify/worker.go`) and the channel test endpoint (`internal/api/channels.go`). These sign requests.
- `ListActiveChannelsForFanout` (`internal/store/queries/alert_rule_channels.sql`, used by `internal/notify/dispatcher.go`) and `ListActiveChannelsForDigest` (`internal/store/queries/report_channels.sql`, used by `internal/store/scheduled_report.go`) also select both columns. Their callers do not read them. `internal/store/alert_rule_channel_test.go` and `report_channel_test.go` assert those fields.
- `notify.SendWebhook`-level code (`internal/notify/webhook.go`) signs only when the secret is non-empty. Slack channels use the same sender with no secret. `internal/notify/webhook_test.go` asserts an unsigned request when the secret is empty.

### Proposed fix

1. **Key.** The existing AES-256-GCM helpers (`internal/crypto`: `Encrypt`, `DecryptWithFallback`) and the existing key, `SSO_ENCRYPTION_KEY`, with `SSO_ENCRYPTION_KEY_PREVIOUS` as fallback. TOTP secrets already use this key.

2. **Associated data:** `"webhook_signing_secret:" + channel_id`. The prefix keeps a webhook ciphertext from being accepted as another kind of secret (SSO client secrets use the bare org ID; TOTP secrets the bare user ID). The channel ID keeps a ciphertext from being moved between channels. The database assigns channel IDs today (`CreateNotificationChannel` returns `id`); the create path changes to generate a UUIDv4 in Go and insert it, so the ID is known when the secret is encrypted.

3. **Schema.** A migration drops `signing_secret` and `signing_secret_secondary` and adds `signing_secret_enc BYTEA NULL` and `signing_secret_secondary_enc BYTEA NULL`. It is destructive: existing secrets are not carried over. This is accepted because the application has no users other than dev testers (CLAUDE.md). It does conflict with the PLAN.md §11.3 requirement that secret rotation causes no delivery gap, so the PR says it plainly. After the migration, an existing webhook channel has no secret until an admin rotates it. Its deliveries fail permanently until then (point 6). An admin re-queues them with the existing "replay deliveries" endpoints after rotating. A migration test runs it on a database holding a webhook channel with both secrets and checks the result. The down file restores empty `TEXT` columns. No migration comment holds a semicolon.

4. **Encryption in the API layer, as for SSO client secrets** (`internal/api/sso.go`): the handler generates the secret, encrypts it, and passes bytes and the channel ID to the store. `CreateNotificationChannel` and `RotateSigningSecret` take the ciphertext. Rotation still moves primary to secondary in one `UPDATE`; ciphertexts move unchanged because the associated data does not name the slot.

5. **Decryption at use, with reloadable keys.** `SSO_ENCRYPTION_KEY` can change at runtime: PLAN.md promises live reload, and `internal/config/reloadable.go` holds the keys in a `configHolder`. `notify.ChannelWebhookConfig` takes a key source, a function that returns the current and previous keys, and decrypts each time a channel is loaded for delivery. The API's channel test endpoint passes `srv.ssoEncryptionKey`/`ssoEncryptionKeyPrevious`, which already prefer the holder. Both worker construction paths in `cmd/cvert-ops/main.go` (inside `serve`, and the standalone `worker`) pass a key source that reads the same holder. If the standalone `worker` has no reload holder, the implementation adds one, as `serve` has, or documents that it must be restarted after a key change. The implementer verifies which, and the PR says which. Test: change the key in the holder between two deliveries; the second delivery uses the new key.

6. **Who refuses unsigned delivery.** The low-level sender keeps its contract (sign when a secret is given), because Slack channels send through it unsigned. `ChannelWebhookConfig` refuses: for a channel of type `webhook`, a missing secret, or one that fails to decrypt with both keys, is an error. The delivery worker treats it as a permanent failure, with the message "signing secret missing: rotate the channel secret" or "signing secret cannot be decrypted with the configured keys". No request is sent. The channel test endpoint returns the same message as a `409` problem. Both callers are tested.

7. **Remove the unused selects.** `ListActiveChannelsForFanout` and `ListActiveChannelsForDigest` stop selecting secret columns. The tests that assert those fields change to assert their absence.

8. **The key becomes required** for `serve` and `worker`: config validation refuses to start without a valid 32-byte hex key, and the error says how to generate one (`openssl rand -hex 32`). Other subcommands (`migrate`, `doctor`, `quota`, `validate-feeds`) keep it optional, except `rotate-encryption-key`, which already requires it. Update: `docker/smoke-test.sh` (it writes an env file without the key; CI runs it), the successful cases in `cmd/cvert-ops/validate_config_test.go`, both compose files, `.env.example`, `README`/deployment docs, and `internal/testutil` if a test server is built from config. The key keeps its name; renaming it to `ENCRYPTION_KEY` is a separate change.

### Tests

- API: after create and after rotate, the stored bytes are not the plaintext and decrypt to the returned secret with the channel's associated data; decrypting with another channel's ID fails.
- Delivery (worker and channel test endpoint): the signature verifies with the secret returned at creation; a secret encrypted under the previous key still works while `SSO_ENCRYPTION_KEY_PREVIOUS` is set; a webhook channel with no secret, and one whose secret fails to decrypt, fail permanently with no request sent (an `httptest` server counts requests); a Slack channel still delivers.
- Key reload between deliveries (point 5).
- Migration on a populated database (point 3).
- Config: `serve` and `worker` refuse to start without the key; `migrate` does not.

---

## 3. Refresh-token reuse inside the grace window (PLAN.md §7.1)

### What the code does

`refreshHandler` (`internal/api/auth.go`) reads the token row. If it is unused and `token_version` matches, `issueRefreshPair` creates a new row and then marks the old one used (two separate store calls). If the row is used:

- more than 60 seconds ago: increments `token_version` (all sessions end) and answers `401`;
- within 60 seconds: `refreshGrace` follows `replaced_by_jti`. If the replacement is unused, it consumes the replacement and issues a new access and refresh pair. If there is no replacement, or the replacement is used (including after logout, which records the token as its own replacement), it answers `401` without incrementing `token_version`.

The original design treated the last case as theft (revoke all sessions).

### Decision for Sam

Facts that bear on it:

- **Usability.** That case occurs in ordinary use. Three tabs refresh at once: tab 1 consumes A and gets B; tab 2 presents A inside the window and consumes B to get C; tab 3 presents A, and B is used. Under the original design, tab 3 ends every session on every device. A refresh racing a logout in another tab lands in the same case.
- **Security.** Revoking here would end a thief's session only in the narrow case where the thief presents A within 60 seconds of the real user and after the replacement chain has also moved on. While B is unused, the thief can take the grace path and gets a new pair. The grace window itself is that exposure, and revoking in this case does not close it. How much the revocation is worth is a risk judgment, and it is Sam's to make.

Recommendation: keep the behaviour as built. If Sam agrees, PLAN.md §7.1 is rewritten so the flow and the "Grace period rationale" paragraph describe one behaviour: the grace path issues a new access and refresh pair from the replacement, and reuse inside the window with no usable replacement gets `401` without revocation, for the reasons above. The "Open work" entry is removed. If Sam chooses revocation, `refreshGrace` increments `token_version` in that case, and the multi-tab cost above is stated in PLAN.md.

### Related fix (proceeds now): refresh is not atomic

`MarkRefreshTokenUsed` runs `UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $2 WHERE jti = $1` without `used_at IS NULL`, after the handler read the row as unused. Two requests with the same unused token at the same moment both pass the read and both issue a pair. The second overwrites `replaced_by_jti`, and two live chains exist. A thief who races the real user this way is never detected.

Fix: one store method does the consume in one transaction:

```go
// ConsumeRefreshToken inserts the replacement token and marks oldJTI used by it,
// in one transaction. It reports false, and stores nothing, if oldJTI was already used.
func (s *Store) ConsumeRefreshToken(ctx context.Context, oldJTI, newJTI, userID uuid.UUID, tokenVersion int, expiresAt time.Time) (bool, error)
```

Inside the transaction: insert the new row (the foreign key on `replaced_by_jti` needs it), then `UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $new WHERE jti = $old AND used_at IS NULL RETURNING jti`. No row returned → roll back (the new row goes with it) and report false. Under concurrency, PostgreSQL's row lock makes the second `UPDATE` wait for the first transaction, then re-check `used_at IS NULL` against the committed row and match nothing. Which transaction wins depends on timing, but exactly one wins. It runs in a transaction helper: CLAUDE.md names `withBypassTx` for pre-context operations such as auth. The existing refresh-token store methods call `s.q` directly, outside any transaction; this method cannot, because the insert and the conditional update must commit or roll back together.

`issueRefreshPair` signs both JWTs first, then calls `ConsumeRefreshToken`. On false, the handler re-reads the old row and takes the used-token path (grace or theft, by age). `refreshGrace` consuming the replacement uses the same method.

Tests:

- Store, deterministic: consume A → true; consume A again → false, and no row for the second new JTI exists; consume with a `userID` that violates the foreign key → error, and A is still unused (rollback).
- Store, contention, deterministic: transaction 1 locks A's row (`SELECT ... FOR UPDATE` in a test transaction held open); `ConsumeRefreshToken(A)` runs in a goroutine and blocks; transaction 1 marks A used and commits; the goroutine returns false. This tests the "re-check after the lock" behaviour without depending on scheduling.
- HTTP: two concurrent refreshes with one token, repeated (`-count=20`). Exactly one consume wins, the other answers through the grace path, and at most one unused token exists at the end. This is a supplementary check. The store tests above are the proof.

---

## 4. Ownership of watchlists, alert rules and reports (PLAN.md §7.3)

### What the code does

Any member can edit or delete any watchlist, watchlist item, alert rule or scheduled report in the org. The checks named "ownership" in `alert_rules.go` and `watchlists.go` (`ValidateWatchlistsOwnership`) confirm that a watchlist belongs to the org, not to a user. `watchlists`, `alert_rules` and `scheduled_reports` have no column that records who created them. Only `saved_searches` has `user_id` and checks it. The PLAN.md permission matrix ("as built") shows member+ with full CRUD, and §7.3 says the original own/any split is not enforced.

### Decision for Sam

- **Shared editing (as built).** Watchlists, rules and reports are org resources that any member can change. This deliberately does not support one use: a member who keeps their own resources and cannot change a teammate's. The `viewer` role does not stand in for that: a viewer cannot create anything, and also loses API-key creation and the inbound ingest endpoint. Accountability for edits is limited: the org audit-log endpoint is Enterprise-only (`internal/api/audit_log.go`), audit writes are asynchronous and best-effort (`internal/audit/writer.go`), and some update and delete paths for watchlists and alert rules write no audit record. If Sam wants edits to be traceable, that is a separate requirement: audit records on every watchlist, item, rule and report mutation.
- **Per-user ownership.** Add `created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL` to the three tables, with a concurrently created index. Members may change only rows they created; admin and owner may change any. Questions that must be answered first: who may change rows whose creator was deleted or deactivated (proposal: admin+ only, plus an admin "reassign owner" action); whether watchlist items follow the watchlist's owner; which user an API key acts as (proposal: the key's creator), and what a `watch`-scoped automation key may do; whether a group (`watchlists.group_id`) grants edit rights (PLAN.md says groups grant none today). The SPA has a watchlist page, whose edit controls would need hiding; alert-rule and report pages do not exist yet (PLAN.md §20), so for them this is a requirement on future pages.

Recommendation: shared editing, recorded in PLAN.md §7.3 as a decision with the trade-offs above, if Sam's model for an org is one team working on shared resources. If Sam wants individual ownership, the second option is the starting point for its own design.

---

## 5. `rotate-encryption-key` and TOTP secrets (PLAN.md §7.4)

### What the code does

`rotateEncryptionKeys` (`cmd/cvert-ops/rotate.go`) re-encrypts only `sso_connections.client_secret_enc`. `mfa_credentials.secret_enc` (TOTP; associated data = user ID) uses the same key. After a rotation, TOTP credentials keep working only while `SSO_ENCRYPTION_KEY_PREVIOUS` is set. If an operator removes it, as the command's help text says they may, every TOTP credential stops verifying. Users who have no other method (email codes, recovery codes) are locked out.

### Proposed fix

Extend the command to re-encrypt, in one transaction:

- `sso_connections.client_secret_enc` (as today; associated data = `org_id`);
- `mfa_credentials.secret_enc` where it is not null (TOTP rows; associated data = `user_id`);
- `notification_channels.signing_secret_enc` and `signing_secret_secondary_enc` where not null (associated data from §2).

**Concurrent edits.** Today the command reads all rows, then updates each by ID. An edit committed between the read and the update (a secret rotation, a new SSO client secret) would be overwritten with the re-encrypted old value. The command reads each table with `SELECT ... FOR UPDATE`, so it holds row locks from the read until the commit. A concurrent edit to a locked row waits, then applies to the re-encrypted row. Rows inserted during the run are written by servers using the current key, so they need no rotation (see the next paragraph). Test: hold the rotation transaction open after its reads (a test hook between read and update), start a concurrent `RotateSigningSecret` that blocks, release, and check the rotated secret is the one the concurrent call returned.

Rename the internal function so it reads as "re-encrypt every encrypted column". Print a count per table.

**Help text and PLAN.md** state the procedure: set the new key as `SSO_ENCRYPTION_KEY` and the old one as `SSO_ENCRYPTION_KEY_PREVIOUS` on every running server and worker (by reload or restart), then run the command, then wait at least five minutes before removing the previous key. In-flight TOTP enrollment tokens carry the secret encrypted under the key in use when they were issued, and they live for `enrollmentTokenTTL`, a fixed five minutes (`internal/api/auth_mfa.go`). That lifetime is not `MFA_PENDING_TOKEN_TTL`, which is configurable. The help text names the constant's value. If a server still runs on the old key when the command runs, rows it writes afterwards use the old key. The procedure prevents that by ordering.

### Tests

Extend `cmd/cvert-ops/rotate_test.go`: seed an SSO connection, a TOTP credential, an email-OTP credential (null `secret_enc`), and a webhook channel with primary and secondary secrets, all encrypted with the old key. Rotate. Each value decrypts with the new key alone and holds the same plaintext. The email-OTP row is untouched. A row that decrypts with neither key rolls back the whole run. Plus the concurrency test above.

---

## 6. Content-Security-Policy and HSTS (PLAN.md §18.3)

### What the code does

`internal/api/server.go` sets `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy` on every response. It sets no CSP, though the same origin serves the SPA. `docker/Caddyfile` sets no headers and says "Caddy adds HSTS automatically for all HTTPS sites". That comment is wrong: Caddy's `header` directive documentation sets HSTS explicitly, and automatic HTTPS does not add it. The Go server never terminates TLS (no `ServeTLS` anywhere), so the reverse proxy is the place to send HSTS. `docker/compose.yml` passes only `CADDY_HOST` into the Caddy container.

### Proposed fix: CSP in the Go server

Add to the security-headers middleware, set before the next handler runs:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

- The built SPA (`web/dist/index.html`) loads one module script and module preloads from `/assets/`, with no inline script, so `script-src 'self'` works.
- `style-src 'unsafe-inline'`: component libraries (reka-ui, vue-sonner) may add `<style>` elements or `style` attributes. Inline styles cannot run script. The implementer tests the SPA under `style-src 'self'` alone in a real browser; if no violation appears on the main pages, the policy drops `'unsafe-inline'`.
- `frame-ancestors 'none'` matches `X-Frame-Options: DENY`.
- huma's documentation page (`/api/v1/docs`) sets its own CSP with `Header().Set`, which replaces this value, so that page keeps loading Stoplight Elements from unpkg (with subresource integrity) under huma's policy.
- The Vite dev server (`:5173`) serves the SPA itself in development, so `npm run dev` is not affected.

Doctor: `HeadersCheck` (`internal/doctor/checks.go`) checks exact header values on `/healthz`, and only when it has a server address: the API's admin doctor endpoint supplies one; the `doctor` CLI has none and skips the check. Add CSP to its expected values. The middleware's own tests, not doctor, prove that the SPA and the docs page get their policies.

### Proposed fix: HSTS in Caddy

- `docker/Caddyfile`: `header Strict-Transport-Security "max-age={$HSTS_MAX_AGE:0}"`. The default `0` is for the `localhost` default host: HSTS on `localhost` would force HTTPS for every other local development server in that browser, and `max-age=0` makes a browser forget an earlier HSTS entry. No `includeSubDomains` or `preload`: they affect hosts the operator may not control. Fix the false comment.
- `docker/compose.yml` (and `compose.prod.yml` if it overrides the service's environment): pass `HSTS_MAX_AGE` into the Caddy container next to `CADDY_HOST`.
- `.env.example` and the Caddyfile header comment: production sets `HSTS_MAX_AGE=31536000`, next to `CADDY_HOST`, `EXTERNAL_URL` and `COOKIE_SECURE`. Deployment docs: an operator with their own TLS proxy sets HSTS there.

### Tests

- Middleware: the CSP header is on an API response and on an SPA response; the docs page has huma's policy, not this one.
- Doctor `HeadersCheck` with a server address: a missing CSP fails it.
- `docker/compose_test.go`: the rendered production compose config gives the Caddy service `HSTS_MAX_AGE` from the env file, following the existing render tests there.
- `docker/smoke-test.sh` (run by CI): sets `HSTS_MAX_AGE` to a test value and asserts the `Strict-Transport-Security` header on an HTTPS response through Caddy; asserts `Content-Security-Policy` on the SPA root.
- Manual, recorded in the implementation log: the built SPA in a browser under the policy, console free of CSP violations on the main pages, and the `style-src 'self'` result.

---

## Out-of-scope defects found during verification

Reported to Sam; not fixed here unless he says so.

- **The encryption sentinel is never written.** `EncryptionSentinelCheck` (`internal/doctor/checks.go`) reads `system_settings` key `encryption_sentinel` and, when it is missing, says to run `serve` once. Nothing writes that row, so the check always warns and never detects a wrong key.
- **Several watchlist and alert-rule mutations write no audit record** (§4).
