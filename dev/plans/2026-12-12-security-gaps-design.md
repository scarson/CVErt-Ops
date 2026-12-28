# Security gaps from the PLAN.md review: proposed fixes

Date: 2026-12-12. Branch: `fix/plan-security-gaps`, from `dev` at `a8ed5a32`.

The 2026-11-14 review of `PLAN.md` (scarson/CVErt-Ops#256) recorded gaps between the design and the code, listed under "Open work" in PLAN.md §18. Six of them are security issues. This document confirms each one against the code on `dev` at `a8ed5a32` and proposes a fix or a decision.

Summary:

| # | Gap | Still present on dev? | Proposal |
|---|---|---|---|
| 1 | GitHub, Google and OIDC sign-in issue full tokens with no MFA step | Yes | Fix |
| 2 | Webhook signing secrets stored as plaintext | Yes | Fix |
| 3 | Refresh-token reuse inside the 60-second grace window does not revoke the session | Yes | Decided: keep as built, record it; plus a race fix |
| 4 | Watchlist, alert rule and report ownership not enforced | Yes; the tables have no owner column | Decided: every role with write access may edit; record it |
| 5 | `rotate-encryption-key` does not re-encrypt TOTP secrets | Yes | Fix |
| 6 | No Content-Security-Policy; no HSTS | Yes; `docker/Caddyfile` wrongly says Caddy adds HSTS automatically | Fix |

All fixes follow TDD (failing test first). Tests that need the database use `testutil.NewTestDB`.

## Decisions

Some choices in these fixes follow the existing design. Others change it and need Sam's approval (CLAUDE.md: architectural decisions are discussed before implementation).

Choices that carry out the design as written, not new decisions:

- **Org SSO sign-in applies app MFA.** PLAN.md §7.4 states the MFA mandates for every user, with no exception for SSO, and the code cannot verify what the identity provider did. A per-connection "trust the IdP's MFA" setting would be a new feature.
- **The remember-device cookie's path widens to `/api/v1/auth`.** PLAN.md §7.4 describes "remember this device" as skipping the challenge at sign-in. With the current path the browser never sends the cookie to the federated callbacks, so the described behaviour cannot work for them without the change.

Decisions that needed Sam's approval, and his answers (2026-12-12):

| Decision | Sam's answer | Affects |
|---|---|---|
| `SSO_ENCRYPTION_KEY` becomes required for `serve` and `worker` | Required | §2, §5 |
| The webhook migration drops existing plaintext secrets, so existing webhook channels need a secret rotation and their failed deliveries a replay. Applying it to a database cannot be undone. | Drop them (development data only) | §2 |
| Refresh-token reuse inside the grace window with no usable replacement: 401 without revoking (as built) or revoke all sessions (original design) | Keep as built | §3 |
| Watchlists, alert rules and reports: editable by every role with write access, or per-user ownership | Every role with write access: `member`, `admin` and `owner` may change any of them; `viewer` is read-only | §4 |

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

   **Disabled accounts.** The callbacks do not check `users.disabled_at` today. The auth middleware refuses a disabled user's access token on every request, but the callbacks still store a refresh token and would write a login-success event. The shared code first refuses a disabled user: no tokens, no pending cookie, a `EventAuthLoginFailed` security event with reason "account disabled" (as `loginHandler` writes), and a `302` to the frontend's `/login?error=account_disabled`. The SPA shows "This account is disabled." for that value. Password sign-in keeps its own handling (it answers like a wrong password, to avoid revealing account status to someone who does not hold the credential; after provider authentication that concern does not apply).

2. **Extract the step computation** from `loginHandler`:

   ```go
   // signInSteps returns the steps a user must complete before full tokens are issued.
   func (srv *Server) signInSteps(ctx context.Context, user *generated.User, deviceToken string) (pending, methods []string, err error)
   ```

   It keeps the current order and rules: `mfa_challenge` if the user has MFA credentials and no valid remember-device token; `password_reset` if `force_password_reset`; `mfa_enrollment_required` if the user has no MFA credentials and a mandate applies. The security event for a used remember-device token moves with it.

   `password_reset` and accounts with no password: an admin cannot force a reset on an account without a password (`internal/api/admin_mfa.go` refuses it), and no store query clears `password_hash`, so `force_password_reset` is set only on accounts that have one. The rule is therefore the same for every path: the step is added when the flag is set. A user who has a password, signs in with GitHub, and is forced to reset it gets the step. Otherwise the compromised password would stay valid. A test pins the invariant at the admin endpoint (forced reset refused for a passwordless account), so the sign-in code needs no special case.

3. **Extract the token issue.** Move "issue the pending token, or issue full tokens" into one method that returns the `Set-Cookie` values and the pending list. `loginHandler` and the three callbacks call it. Lockout is unchanged: password sign-in resets the lockout counter only when no `mfa_challenge` remains; the callbacks do not touch the counter, because no password was tried. `mfaVerifyHandler` keys lockout by the user's email, so MFA failures after federated sign-in count against the same counter.

4. **Remember-device cookie path.** `issueRememberDeviceToken` (`internal/api/auth_mfa.go`), called when an MFA verification succeeds with "remember this device", sets the `mfa_device_token` cookie with `Path=/api/v1/auth/login`. A browser therefore does not send it to `/api/v1/auth/oauth/github/callback`, `/api/v1/auth/oauth/google/callback` or `/api/v1/auth/oidc/callback`. Change the path to `/api/v1/auth`. The browser then also sends the cookie to the other `/api/v1/auth/*` routes (register, invitations, password reset, MFA management); none of them reads it, and it is HttpOnly. Any code that expires the cookie uses the new path. A cookie issued earlier with the old path stays in the browser and keeps working for password sign-in until it expires; it is not sent to the callbacks. Dev testers re-verify once to get one with the new path.

5. **Redirect target.** Build URLs from `FRONTEND_URL` with `url.JoinPath`, never by concatenation: `FRONTEND_URL` defaults to `/` (`internal/config/config.go`), and `"/" + "/login"` gives `//login`, a network-path reference to a host named `login`. One helper, `frontendURL(path string, query url.Values) string`, is used by every callback. Supported shapes: `/` (same origin) and an absolute origin with or without a trailing slash. Hosting the SPA under a subpath is not supported (the router uses `createWebHistory()` with no base, and the built assets use root paths), and this change does not add it. Tests assert the exact `Location` for `FRONTEND_URL` = `/`, `https://app.example.com` and `https://app.example.com/`.

6. **Callbacks with pending steps** set the pending cookie, expire the full-session cookies, and redirect `302` to the frontend's `/login?continue=1`. The URL carries no step names and no token. Without pending steps, the GitHub and Google callbacks behave as today (full tokens, redirect to the frontend root, through the helper).

7. **New endpoint: `GET /api/v1/auth/sign-in-state`.** It reads the `mfa_pending_token` cookie, validates it as the MFA endpoints do (signature, expiry, `token_version` against the user row), and returns `{pending, methods, email}`: the steps and methods from its claims, and the user's current email from the user row. The SPA's step screens show the email, and after a provider redirect the SPA has no other way to know it. It answers `401` with `urn:cvert:error:pending-session-invalid` (`problemTypePendingSessionInvalid`) when the cookie is missing, invalid or expired. It uses `authRateLimit` like the other sign-in routes, is declared in the OpenAPI spec, and is added to PLAN.md Appendix B.

8. **SPA.** On `LoginView` mount, if the query holds `continue=1`, the auth store calls `GET /auth/sign-in-state`; on success it sets `pendingSteps`, the methods, and `signInEmail` (the store field the step components read: the email-code challenge shows it, and the forced-password step puts it in a hidden username field for password managers), so the existing step components take over. On `401` it shows the sign-in form with "Your sign-in expired. Sign in again." The query parameter is removed with `router.replace`.

9. **OIDC callback** redirects through the helper, like GitHub and Google: to the frontend root on success, to `/login?continue=1` when steps are pending. Its JSON answer ends a browser on a raw JSON page, and the SPA has no SSO button yet, so nothing depends on it. Its tests change from `200` JSON to `302`.

10. **Security events.** The callbacks write `EventAuthLoginSuccess` (with `pending` details when steps remain), as `loginHandler` does. Today they write none.

### Tests

Integration tests use the existing provider fixtures (`internal/api/oauth_github_test.go` serves a simulated GitHub API with `httptest`; Google and OIDC tests do the same). They are integration tests of our handlers against recorded provider behaviour, not end-to-end tests, and are named that way.

Fixture changes first. The three provider fixtures build `config.Config` literals, which get no environment defaults: `MFAPendingTokenTTL` is zero (a pending token would expire at once), GitHub and Google have no encryption key (TOTP verification needs it), and all three pass `ServerDeps{}`, so there is no security event writer. Extend all three to match the MFA test server in `internal/api/auth_mfa_test.go`: a positive `MFAPendingTokenTTL`, the same encryption key configuration, and the real event writer. Event assertions wait for the writer's pending writes the way that file does, because events are written asynchronously.

- Per callback (GitHub, Google, OIDC): a user with TOTP → `302` to the exact `/login?continue=1` URL, pending cookie set, and expiring `Set-Cookie` headers for `access_token` and `refresh_token` with the paths `clearAuthCookies` uses (follow `internal/api/auth_session_test.go`); a user with no MFA and no mandate → full tokens as today; a user under an org `mfa_required_all` mandate → `mfa_enrollment_required`; a valid remember-device token → full tokens; forced reset → `password_reset`.
- Remember-device cookie: a client with a standards-following cookie jar (`net/http/cookiejar`) signs in with a password, passes an MFA verification with "remember this device" (the response that issues the cookie), then calls a callback URL; the callback must receive the cookie. This tests the path, which a test that sets the cookie by hand would not.
- Disabled account, per callback: `302` to `/login?error=account_disabled`, no token or pending cookie, no refresh-token row; one `EventAuthLoginFailed` event for that user with reason "account disabled", and no login-success event.
- Redirect helper: the three `FRONTEND_URL` shapes above.
- `sign-in-state`: valid cookie (response includes the email), missing cookie, expired cookie, cookie after a `token_version` increment.
- Flow test: GitHub callback for a TOTP user, then `sign-in-state`, then `mfa/verify` with a valid code → full tokens.
- Admin endpoint: forced reset on a passwordless account is refused (pins the invariant in point 2).
- `loginHandler` tests pass unchanged.
- SPA unit tests: the auth store restores `pendingSteps`, methods and `signInEmail` from `sign-in-state`; `LoginView` with `?continue=1` shows the first step; the email-code challenge shows the restored email; the forced-password step's username field holds it; with a `401` the view shows the form and the message; with `?error=account_disabled` it shows the disabled message.
- Not automated: a sign-in through the real GitHub and Google providers needs their credentials. The PR says so; Sam checks it by hand if he wants it checked.

---

## 2. Encrypt webhook signing secrets at rest (PLAN.md §11.3)

### What the code does

`notification_channels.signing_secret` and `signing_secret_secondary` are `TEXT` (migration `000017`). The store generates the secret (`generateSigningSecret`, 32 random bytes as hex) on create and on rotate; only `webhook` channels get one. Readers:

- `GetNotificationChannelForDelivery` → `notify.ChannelWebhookConfig` → the delivery worker (`internal/notify/worker.go`) and the channel test endpoint (`internal/api/channels.go`). These sign requests.
- `ListActiveChannelsForFanout` (`internal/store/queries/alert_rule_channels.sql`, used by `internal/notify/dispatcher.go`) and `ListActiveChannelsForDigest` (`internal/store/queries/report_channels.sql`, used by `internal/store/scheduled_report.go`) also select both columns. Their callers do not read them. `internal/store/alert_rule_channel_test.go` and `report_channel_test.go` assert those fields.
- The low-level sender `notify.Send` (`internal/notify/webhook.go`) signs only when it is given a secret; `internal/notify/webhook_test.go` asserts an unsigned request when the secret is empty. Every channel of type `webhook` gets a secret at creation, whatever its format: the JSON format and the Slack format (PLAN.md §11.1 defines Slack as a webhook format) are both signed. The worker passes the channel's signing configuration to Slack delivery (`internal/notify/slack_delivery.go`), and `internal/notify/slack_worker_test.go` requires a signature header on every Slack message.

### Proposed fix

1. **Key.** The existing AES-256-GCM helpers (`internal/crypto`: `Encrypt`, `DecryptWithFallback`) and the existing key, `SSO_ENCRYPTION_KEY`, with `SSO_ENCRYPTION_KEY_PREVIOUS` as fallback. TOTP secrets already use this key.

2. **Associated data:** `"webhook_signing_secret:" + channel_id`. The prefix keeps a webhook ciphertext from being accepted as another kind of secret (SSO client secrets use the bare org ID; TOTP secrets the bare user ID). The channel ID keeps a ciphertext from being moved between channels. The database assigns channel IDs today (`CreateNotificationChannel` returns `id`); the create path changes to generate a UUIDv4 in Go and insert it, so the ID is known when the secret is encrypted.

3. **Schema.** A migration drops `signing_secret` and `signing_secret_secondary` and adds `signing_secret_enc BYTEA NULL` and `signing_secret_secondary_enc BYTEA NULL`. It is destructive: existing secrets are not carried over (approved by Sam, see the Decisions table). The reason: the application has no users other than dev testers (CLAUDE.md). It conflicts with the PLAN.md §11.3 requirement that a secret change causes no delivery gap, so the PR says it plainly. After the migration, an existing webhook channel has no secret until an admin rotates it, and its deliveries fail permanently until then (point 6). Recovery: the admin rotates the secret, gives the new secret to the receiving system, and only then re-queues the failed deliveries with the existing replay endpoints. Replay takes only failed or cancelled deliveries and is limited to ten replay operations per org per hour (`internal/api/deliveries.go`), so a large backlog can take several hours to replay. A migration test runs it on a database holding a webhook channel with both secrets and checks the result. A recovery test: channel with no secret → delivery fails permanently with the "rotate the channel secret" message → rotate → replay → the delivery arrives signed with the new secret. The down file restores empty `TEXT` columns. No migration comment holds a semicolon.

4. **Encryption in the API layer, as for SSO client secrets** (`internal/api/sso.go`): the handler generates the secret, encrypts it, and passes the ciphertext and the channel ID to the store. The store operations become:

   ```go
   // CreateNotificationChannel inserts a channel with the given ID. secretEnc is nil for non-webhook types.
   CreateNotificationChannel(ctx context.Context, orgID, id uuid.UUID, name, typ string, config []byte, secretEnc []byte) (*generated.CreateNotificationChannelRow, error)
   // RotateSigningSecret moves the current secret to the secondary slot and stores newSecretEnc as primary.
   // It reports false if no live channel with that ID exists in the org.
   RotateSigningSecret(ctx context.Context, orgID, id uuid.UUID, newSecretEnc []byte) (bool, error)
   ```

   `CreateNotificationChannel` keeps returning the generated create-query row type it returns today; it only loses the plaintext secret it returns now. The parameter list follows the current method's order where it can; the implementer matches the existing parameter names.

   The rotate handler generates the plaintext, encrypts it, calls the store, answers `404` as today when the store reports false, and returns the plaintext once. Rotation still moves primary to secondary in one `UPDATE`; ciphertexts move unchanged because the associated data does not name the slot.

5. **Decryption at use; key changes.** `notify.ChannelWebhookConfig` takes a key source, a function that returns the current and previous keys, and decrypts each time a channel is loaded for delivery.
   - **Inside `serve`**, keys can change at runtime: `serve` builds a reloadable `configHolder` (`internal/config/reloadable.go`) and reloads it on SIGHUP and the admin reload endpoint. The delivery worker that `serve` builds gets a key source reading that holder; the channel test endpoint uses `srv.ssoEncryptionKey`/`ssoEncryptionKeyPrevious`, which already prefer the holder. Test: change the key in the holder between two deliveries; the second delivery uses the new key.
   - **The standalone `worker`** (`runWorker`, `cmd/cvert-ops/main.go`) has no reload holder. It reads the keys from its environment at startup, and a key change takes effect when it is restarted. This change does not add reload to it. PLAN.md's statement that encryption keys reload live is corrected to say that it holds for `serve` only. Test: the standalone worker's key source returns the keys from the config it was started with.

6. **Who refuses unsigned delivery.** The low-level sender `notify.Send` keeps its contract (sign when given a secret) and its existing test. `ChannelWebhookConfig` refuses: for a channel of type `webhook`, in either format, a missing secret, or one that decrypts with neither key, is an error. The delivery worker treats it as a permanent failure, with the message "signing secret missing: rotate the channel secret" or "signing secret cannot be decrypted with the configured keys". No request is sent. The channel test endpoint returns the same message as a `409` problem. Both callers are tested, for the JSON and the Slack format, and the existing Slack signature assertions keep passing.

7. **Remove the unused selects.** `ListActiveChannelsForFanout` and `ListActiveChannelsForDigest` stop selecting secret columns. The tests that assert those fields change to assert their absence.

8. **The key becomes required** for `serve` and `worker` (approved by Sam, see the Decisions table): config validation refuses to start without a valid 32-byte hex key, and the error says how to generate one (`openssl rand -hex 32`). Other subcommands (`migrate`, `doctor`, `quota`, `validate-feeds`) keep it optional, except `rotate-encryption-key`, which already requires it. Compose enforces it as well, following its convention for `JWT_SECRET` (`${SSO_ENCRYPTION_KEY:?...}` in `docker/compose.yml`; `compose.prod.yml` already passes the variable). Update: `docker/smoke-test.sh` (it writes an env file without the key; CI runs it); the shared required-environment fixtures and the first-run test in `docker/compose_test.go` (the first-run test copies `.env.example` and supplies only `JWT_SECRET`; it must supply the key too, and the README first-run steps say to generate it); the successful cases in `cmd/cvert-ops/validate_config_test.go`; `.env.example`; README and deployment docs; `internal/testutil` if a test server is built from config. The key keeps its name; renaming it to `ENCRYPTION_KEY` is a separate change.

### Tests

- API: after create and after rotate, the stored bytes are not the plaintext and decrypt to the returned secret with the channel's associated data; decrypting with another channel's ID fails.
- Delivery (worker and channel test endpoint, JSON and Slack formats): the signature verifies with the secret returned at creation; a secret encrypted under the previous key still works while `SSO_ENCRYPTION_KEY_PREVIOUS` is set; a webhook channel with no secret, and one whose secret fails to decrypt, fail permanently with no request sent (an `httptest` server counts requests).
- Key changes (point 5): reload inside `serve`; startup keys in the standalone worker.
- Migration on a populated database, and the recovery test (point 3).
- Config: `serve` and `worker` refuse to start without the key; `migrate` does not. Compose: rendering without the key fails with the message; the first-run test passes with the key generated as the README says.

---

## 3. Refresh-token reuse inside the grace window (PLAN.md §7.1)

### What the code does

`refreshHandler` (`internal/api/auth.go`) reads the token row. If it is unused and `token_version` matches, `issueRefreshPair` creates a new row and then marks the old one used (two separate store calls). If the row is used:

- more than 60 seconds ago: increments `token_version` (all sessions end) and answers `401`;
- within 60 seconds: `refreshGrace` follows `replaced_by_jti`. If the replacement is unused, it consumes the replacement and issues a new access and refresh pair. If there is no replacement, or the replacement is used (including after logout, which records the token as its own replacement), it answers `401` without incrementing `token_version`.

The original design treated the last case as theft (revoke all sessions).

### Decision

Facts that bear on it:

- **Usability.** That case occurs in ordinary use. Three tabs refresh at once: tab 1 consumes A and gets B; tab 2 presents A inside the window and consumes B to get C; tab 3 presents A, and B is used. Under the original design, tab 3 ends every session on every device. A refresh racing a logout in another tab lands in the same case.
- **Security.** Revoking here would end a thief's session only in the narrow case where the thief presents A within 60 seconds of the real user and after the replacement chain has also moved on. While B is unused, the thief can take the grace path and gets a new pair. The grace window itself is that exposure, and revoking in this case does not close it. How much the revocation is worth is a risk judgment, and it is Sam's to make.

Decision (Sam, 2026-12-12): keep the behaviour as built. PLAN.md §7.1 is rewritten so the flow and the "Grace period rationale" paragraph describe one behaviour: the grace path issues a new access and refresh pair from the replacement, and reuse inside the window with no usable replacement gets `401` without revocation, for the reasons above. The "Open work" entry is removed. The race-fix PR makes this PLAN.md change, since it edits §7.1 anyway.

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

Result contract: `(true, nil)` means this call consumed the token and the replacement row exists; `(false, nil)` means the token was already used, and the transaction was rolled back, so nothing was stored; `(false, err)` means the operation failed or its outcome is unknown. An error before the commit leaves nothing stored. An error from the commit itself does not prove that: the commit may have succeeded without the confirmation arriving. The handler answers `500` on any error and issues no cookies, so a token from an unconfirmed consume is never handed out. The worst case is an unused row the client never received, which expires with the others. The handler takes the used-token path on `(false, nil)`.

Tests:

- Store, sequential: consume A with new JTI B → `true`; A is used with `replaced_by_jti = B`; B exists unused. Consume A again with new JTI C → `false`; no row for C exists. That second call inserted C before its conditional update matched nothing, so this is the rollback-after-a-successful-write case. A is unchanged (`replaced_by_jti` still B).
- Store, error: consume with a `userID` that violates the foreign key → an error, `false`, and A still unused.
- Store, contention: a test transaction locks A's row (`SELECT ... FOR UPDATE`) and stays open. `ConsumeRefreshToken(A, B)` starts in a goroutine. The test waits until that goroutine's backend is observed waiting on a lock, by polling `pg_stat_activity` (`wait_event_type = 'Lock'`), as `internal/store/admin_delivery_test.go` does. Then the test transaction marks A used by X (an inserted row) and commits. The goroutine returns `(false, nil)`; B does not exist; A's `replaced_by_jti` is X. Because the test observes the lock wait before releasing, it cannot pass without exercising contention.
- HTTP, supplementary: two concurrent refreshes with one token, repeated (`-count=20`). Both answer `200`: one through the normal path, one through the grace path. At the end, the chain from A is A → B → C with exactly one unused token, C. The store tests above are the proof; this test checks the handler wiring.

---

## 4. Ownership of watchlists, alert rules and reports (PLAN.md §7.3)

### What the code does

Any member can edit or delete any watchlist, watchlist item, alert rule or scheduled report in the org. The checks named "ownership" in `alert_rules.go` and `watchlists.go` (`ValidateWatchlistsOwnership`) confirm that a watchlist belongs to the org, not to a user. `watchlists`, `alert_rules` and `scheduled_reports` have no column that records who created them. Only `saved_searches` has `user_id` and checks it. The PLAN.md permission matrix ("as built") shows member+ with full CRUD, and §7.3 says the original own/any split is not enforced.

### Decision

- **Shared editing (as built).** Watchlists, rules and reports are org resources that any member can change. This deliberately does not support one use: a member who keeps their own resources and cannot change a teammate's. The `viewer` role does not stand in for that: a viewer cannot create anything, and also loses API-key creation and the inbound ingest endpoint. Accountability for edits is limited: the org audit-log endpoint is Enterprise-only (`internal/api/audit_log.go`), audit writes are asynchronous and best-effort (`internal/audit/writer.go`). The main update and delete of watchlists and alert rules are audited, but adding and removing watchlist items (`internal/api/watchlists.go`) and binding and unbinding a rule's channels (`internal/api/alert_rules.go`) appear not to be (confirm handler by handler when that work is planned). If Sam wants all edits to be traceable, that is a separate requirement: audit records on watchlist contents and channel bindings, not only on the resources themselves.
- **Per-user ownership.** Add `created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL` to the three tables, with a concurrently created index. Members may change only rows they created; admin and owner may change any. Questions that must be answered first: who may change rows whose creator was deleted or deactivated (proposal: admin+ only, plus an admin "reassign owner" action); whether watchlist items follow the watchlist's owner; which user an API key acts as (proposal: the key's creator), and what a `watch`-scoped automation key may do; whether a group (`watchlists.group_id`) grants edit rights (PLAN.md says groups grant none today). The SPA has a watchlist page, whose edit controls would need hiding; alert-rule and report pages do not exist yet (PLAN.md §20), so for them this is a requirement on future pages.

Decision (Sam, 2026-12-12): every role with write access may change any watchlist, watchlist item, alert rule or scheduled report in the org. Those roles are `member`, `admin` and `owner`; `viewer` is read-only, and a `watch`-scoped API key keeps its narrower allow-list. PLAN.md §7.3 replaces the "Open: decide whether to enforce ownership" sentence with this decision and the trade-offs above (no per-user ownership; audit limits). The "Open work" entry is removed. No code changes. The coordinating session makes this PLAN.md change on the design branch.

---

## 5. `rotate-encryption-key` and TOTP secrets (PLAN.md §7.4)

### What the code does

`rotateEncryptionKeys` (`cmd/cvert-ops/rotate.go`) re-encrypts only `sso_connections.client_secret_enc`. `mfa_credentials.secret_enc` (TOTP; associated data = user ID) uses the same key. After a key change, TOTP credentials enrolled before it are still encrypted under the previous key, and they keep verifying only while `SSO_ENCRYPTION_KEY_PREVIOUS` is set (credentials enrolled after the change use the current key). If an operator removes the previous key after running the command, as its help text says they may, those older credentials stop verifying. Their users are locked out unless they have another method (email codes, recovery codes).

### Proposed fix

Extend the command to re-encrypt, in one transaction:

- `sso_connections.client_secret_enc` (as today; associated data = `org_id`);
- `mfa_credentials.secret_enc` where it is not null (TOTP rows; associated data = `user_id`);
- `notification_channels.signing_secret_enc` and `signing_secret_secondary_enc` where not null (associated data from §2).

**Concurrent edits.** Today the command reads all rows, then updates each by ID. An edit committed between the read and the update (a secret rotation, a new SSO client secret) would be overwritten with the re-encrypted old value. The command reads each table with `SELECT ... FOR UPDATE`, so it holds row locks from the read until the commit. A concurrent `UPDATE` of a locked row waits, then applies to the re-encrypted row.

Row locks do not stop plain reads, so one writer must change: the SSO connection update (`internal/api/sso.go`, `UpdateSSOConnection` in `internal/store/queries/sso.sql`) reads the whole connection, keeps the old `client_secret_enc` when the request omits the client secret, and writes every column back. A metadata-only edit that read before the rotation and writes after it restores the old ciphertext. Fix: the update query takes a nullable secret and sets `client_secret_enc = COALESCE($secret, client_secret_enc)`, and the handler passes null when the request omits the secret. The stored value then always comes from the database at write time. The other encrypted-column writers already write a value they just produced (TOTP enrollment inserts a row; webhook rotation writes a new secret and moves the stored primary in one `UPDATE`).

Rows inserted during the run are written by processes using the current key, so they need no rotation (see the procedure below).

Tests:
- Webhook: hold the rotation transaction open after its reads (a test hook between read and update); run `RotateSigningSecret` with a known ciphertext concurrently, observe that it waits on a lock (`pg_stat_activity`, as in §3), release; the stored primary is the concurrent call's ciphertext and the secondary is the re-encrypted former primary.
- SSO: read the connection, run the rotation to completion, then apply a metadata-only update from the earlier read; the stored secret still decrypts with the new key alone, and the metadata change is present.

Rename the internal function so it reads as "re-encrypt every encrypted column". Print a count per table.

**Procedure.** Each process reads the keys from its own source:
- `serve` reads them from its environment at startup, and its config holder can reload them from the secrets file on SIGHUP or the admin reload endpoint. A reload sets a key only when the file gives it a non-empty value. It cannot remove a key that is already loaded.
- The standalone `worker` reads them from its environment at startup only (§2 point 5).
- `rotate-encryption-key` reads them from its own environment.

A reload is not used for a key change. It changes what later reads of the config return, but a request that has already read the old key (an SSO connection being saved, a TOTP enrollment being confirmed) still writes with it after the reload. A restart does wait for those: graceful shutdown stops accepting requests and lets in-flight requests finish before the process exits (PLAN.md §18.1).

So the help text and PLAN.md give this order:
1. Give every `serve` and `worker` process the new key as `SSO_ENCRYPTION_KEY` and the old one as `SSO_ENCRYPTION_KEY_PREVIOUS`, and restart them. Under Docker Compose, a restart (`docker compose restart`) does not apply changed environment variables: recreate the services with `docker compose up -d`, which recreates containers whose configuration changed. `docker compose ps` shows the new containers' creation times. After this step, every process uses the new key, and no request that read the old key is still running.
2. Run `rotate-encryption-key` with the same two variables.
3. Wait at least five minutes. In-flight TOTP enrollment tokens carry the secret encrypted under the key in use when they were issued, and they live for `enrollmentTokenTTL`, a fixed five minutes (`internal/api/auth_mfa.go`). That lifetime is not `MFA_PENDING_TOKEN_TTL`, which is configurable.
4. Remove `SSO_ENCRYPTION_KEY_PREVIOUS` and restart (under Compose, recreate) every `serve` and `worker` process. A reload does not remove a loaded key.

Test: the existing reload code keeps a loaded previous key when the file omits it. This pins the behaviour that step 4 documents.

### Tests

Extend `cmd/cvert-ops/rotate_test.go`: seed an SSO connection, a TOTP credential, an email-OTP credential (null `secret_enc`), and a webhook channel with primary and secondary secrets, all encrypted with the old key. Rotate. Each value decrypts with the new key alone and holds the same plaintext. The email-OTP row is untouched. A row that decrypts with neither key rolls back the whole run. Plus the concurrency tests above.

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

Doctor: `SecurityHeadersCheck` (`internal/doctor/checks.go`) checks exact header values on `/healthz`, and only when it has a server address: the API's admin doctor endpoint supplies one; the `doctor` CLI has none and skips the check. Add CSP to its expected values. The middleware's own tests, not doctor, prove that the SPA and the docs page get their policies.

### Proposed fix: HSTS in Caddy

- `docker/Caddyfile`: `header Strict-Transport-Security "max-age={$HSTS_MAX_AGE:0}"`. The default `0` is for the `localhost` default host: HSTS on `localhost` would force HTTPS for every other local development server in that browser, and `max-age=0` makes a browser forget an earlier HSTS entry. No `includeSubDomains` or `preload`: they affect hosts the operator may not control. Fix the false comment.
- `docker/compose.yml` (and `compose.prod.yml` if it overrides the service's environment): pass `HSTS_MAX_AGE: ${HSTS_MAX_AGE:-0}` into the Caddy container next to `CADDY_HOST`, so the container always receives a number and the result does not depend on how Caddy treats an empty variable.
- `.env.example` and the Caddyfile header comment: production sets `HSTS_MAX_AGE=31536000`, next to `CADDY_HOST`, `EXTERNAL_URL` and `COOKIE_SECURE`. Deployment docs: an operator with their own TLS proxy sets HSTS there.

### Tests

- Middleware: the CSP header is on an API response and on an SPA response; the docs page has huma's policy, not this one.
- Doctor `SecurityHeadersCheck` with a server address, extending its cases in `internal/doctor/doctor_test.go`: a missing CSP fails it.
- `docker/compose_test.go`, following the existing render tests: with `HSTS_MAX_AGE` set in the env file, the rendered production config gives the Caddy service that value; with it omitted, the Caddy service gets `0`.
- `docker/smoke-test.sh` (run by CI): sets `HSTS_MAX_AGE` to a test value and asserts the `Strict-Transport-Security` header on an HTTPS response through Caddy; asserts `Content-Security-Policy` on the SPA root.
- Manual, recorded in the implementation log: the built SPA in a browser under the policy, console free of CSP violations on the main pages, and the `style-src 'self'` result.

---

## Out-of-scope defects found during verification

Reported to Sam; not fixed here unless he says so.

- **The encryption sentinel is never written.** `EncryptionSentinelCheck` (`internal/doctor/checks.go`) reads `system_settings` key `encryption_sentinel` and, when it is missing, says to run `serve` once. Nothing writes that row, so the check always warns and never detects a wrong key.
- **Watchlist item changes and rule channel bindings may write no audit record** (§4).
