# Security gaps from the PLAN.md review: proposed fixes

Date: 2026-12-12. Branch: `fix/plan-security-gaps`, from `dev` at `a8ed5a32`.

The 2026-11-14 review of `PLAN.md` (scarson/CVErt-Ops#256) recorded gaps between the design and the code, listed under "Open work" in PLAN.md §18. Six of them are security issues. This document confirms each one against the code on `dev` at `a8ed5a32` and proposes a fix. Two items need a decision from Sam before any code is written; this document gives a recommendation for each.

Status legend: **Fix** means the approach below is proposed for implementation. **Decision** means Sam chooses between the options given.

Summary:

| # | Gap | Still present on dev? | Proposal |
|---|---|---|---|
| 1 | GitHub, Google and OIDC sign-in issue full tokens with no MFA step | Yes | Fix |
| 2 | Webhook signing secrets stored as plaintext | Yes | Fix (needs one config decision, recommended below) |
| 3 | Refresh-token reuse inside the 60-second grace window does not revoke the session | Yes | Decision: keep the current behaviour and record it; also fix a related race found during verification |
| 4 | Watchlist, alert rule and report ownership not enforced | Yes; the tables have no owner column | Decision |
| 5 | `rotate-encryption-key` does not re-encrypt TOTP secrets | Yes | Fix |
| 6 | No Content-Security-Policy; no HSTS | Yes; `docker/Caddyfile` wrongly says Caddy adds HSTS automatically | Fix |

Out-of-scope defects found during verification are listed at the end.

All fixes follow TDD (failing test first). Tests that need the database use `testutil.NewTestDB`.

---

## 1. MFA for federated sign-in (PLAN.md §7.2, §7.4)

### What the code does

- `githubCallbackHandler` (`internal/api/oauth_github.go`) and `googleCallbackHandler` (`internal/api/oauth_google.go`) look up or create the user, upsert the identity, issue an access token and a refresh token as cookies, and redirect to `FRONTEND_URL`.
- `oidcCallbackHandler` (`internal/api/oauth_oidc.go`) does the same for org SSO, but answers `200` with `{"user_id": ...}` JSON in place of a redirect.
- None of the three checks `UserHasMFACredentials`, the MFA mandates (`UserMFARequired`), the remember-device cookie, or `force_password_reset`.
- Password sign-in (`loginHandler`, `internal/api/auth.go` lines 392–513) computes a list of pending steps (`mfa_challenge`, `password_reset`, `mfa_enrollment_required`). If the list is not empty, it issues an `mfa_pending_token` cookie (`MFA_PENDING_TOKEN_TTL`, 5 minutes), clears any full-session cookies, and returns `{pending, methods}` in the response body. The SPA (`web/src/stores/auth.ts`) holds `pendingSteps` in memory from that body. It cannot read the pending cookie, which is HttpOnly.

Effect: a user with TOTP enrolled, or a user whose org mandates MFA, can sign in with GitHub, Google or SSO and skip MFA completely.

### Proposed fix

1. **Extract the step computation.** Move the block that computes `pending` and `methods` out of `loginHandler` into one method used by all four sign-in paths:

   ```go
   // signInSteps returns the steps a user must complete before full tokens are issued.
   func (srv *Server) signInSteps(ctx context.Context, user *generated.User, deviceToken string) (pending, methods []string, err error)
   ```

   It keeps the current order and rules: `mfa_challenge` if the user has MFA credentials and no valid remember-device token; `password_reset` if `force_password_reset`; `mfa_enrollment_required` if the user has no MFA credentials and a mandate applies. The security event for a used remember-device token moves with it.

   One rule differs for federated sign-in. **`password_reset` is added only when the user has a password hash.** A federated-only user has no password, so they cannot complete the step. A user who has a password and is forced to reset it still gets the step after GitHub, Google or SSO sign-in. Otherwise the compromised password would stay valid while the user signs in another way.

2. **Extract the token issue.** Move "issue the pending token, or issue full tokens" into one method that returns the `Set-Cookie` values and the pending list. `loginHandler` and the three callbacks call it. The lockout rule stays as it is: password sign-in resets the lockout counter only when no `mfa_challenge` remains. The callbacks do not touch the lockout counter, because no password was tried. `mfaVerifyHandler` keys lockout by the user's email, so MFA failures after federated sign-in count against the same counter as password and MFA failures.

3. **Callbacks with pending steps.** When `pending` is not empty, the callback sets the pending-token cookie, clears full-session cookies (as `loginHandler` does), and redirects with `302` to `FRONTEND_URL + "/login?continue=1"`. The URL carries no step names and no token.

4. **New endpoint: `GET /api/v1/auth/sign-in-state`.** It reads the `mfa_pending_token` cookie, validates it with the same validation the MFA endpoints use (signature, expiry, `token_version` against the user row), and returns `{pending, methods}` from its claims. It answers `401` with `urn:cvert:error:pending-session-invalid` (the existing problem type, `problemTypePendingSessionInvalid`) when the cookie is missing, invalid or expired. It is rate-limited with `authRateLimit` like the other sign-in routes. It is declared in the OpenAPI spec.

5. **SPA.** On `LoginView` mount, if the query holds `continue=1`, the auth store calls `GET /auth/sign-in-state` and, on success, sets `pendingSteps` and the methods, so the existing step components (`MfaChallengeStep`, enrollment, password change) take over. On `401` it shows the sign-in form with a message that the sign-in expired. The query parameter is removed from the URL with `router.replace`.

6. **OIDC callback.** Make it redirect to `FRONTEND_URL` on success, like the GitHub and Google callbacks, and to `/login?continue=1` when steps are pending. Today it answers JSON, which a browser ends on as a raw JSON page. The SPA has no SSO button yet, so nothing depends on the JSON answer. Its tests change from expecting `200` JSON to expecting `302`.

7. **Security events.** The callbacks write `EventAuthLoginSuccess` (with `pending` details when steps remain), as `loginHandler` does. Today they write none.

### Decision inside this fix (recommendation given)

Should org SSO sign-in apply app MFA, or trust the identity provider's MFA? This proposal applies app MFA to SSO exactly as to the other paths: PLAN.md §7.4 states the mandates without an exception for SSO, and the code cannot verify what the IdP did. A per-connection "trust IdP MFA" setting, based on the `amr` or `acr` claims, can be added later if an org asks for it. It is not part of this change.

### Tests

- One test per callback (GitHub, Google, OIDC) for: user with TOTP → `302` to `/login?continue=1`, pending cookie set, no `access_token` or `refresh_token` cookie; user with no MFA and no mandate → full tokens as today; user under an org `mfa_required_all` mandate → `mfa_enrollment_required`; valid remember-device cookie → full tokens; forced reset with a password hash → `password_reset`; forced reset without one → no `password_reset`.
- `sign-in-state`: valid cookie, missing cookie, expired cookie, cookie after a `token_version` increment.
- An end-to-end test: GitHub callback for a TOTP user, then `sign-in-state`, then `mfa/verify` with a valid code → full tokens.
- `loginHandler` tests stay green unchanged (refactor check).
- SPA unit test: `LoginView` with `?continue=1` loads the steps; with a `401` it shows the form and the message.

---

## 2. Encrypt webhook signing secrets at rest (PLAN.md §11.3)

### What the code does

`notification_channels.signing_secret` and `signing_secret_secondary` are `TEXT` (migration `000017`). The store generates the secret (`generateSigningSecret`, 32 random bytes as hex) on create and on rotate, and `GetNotificationChannelForDelivery` returns it in plaintext. The delivery worker (`internal/notify/worker.go`) and the channel test endpoint (`internal/api/channels.go`) read it through that one method. `ListChannelsForRule` and `ListChannelsForReport` also select both columns.

### Proposed fix

1. **Key.** Use the existing AES-256-GCM helpers (`internal/crypto`: `Encrypt`, `DecryptWithFallback`) and the existing key, `SSO_ENCRYPTION_KEY`, with `SSO_ENCRYPTION_KEY_PREVIOUS` as the fallback. This is the key TOTP secrets already use, and `rotate-encryption-key` already rotates it.

2. **Associated data.** `"webhook_signing_secret:" + channel_id`. The purpose prefix stops a ciphertext from being accepted where another kind of secret is expected (SSO client secrets use the bare org ID). The channel ID stops a ciphertext from being moved between channels. Today the database assigns the ID on insert (`CreateNotificationChannel` returns it). The create path changes to generate a UUIDv4 in Go and pass it to the insert, so the ID is known when the secret is encrypted.

3. **Schema.** A migration drops `signing_secret` and `signing_secret_secondary` and adds `signing_secret_enc BYTEA NULL` and `signing_secret_secondary_enc BYTEA NULL`. The application has no users other than dev testers (CLAUDE.md), so existing secrets are not migrated. Existing webhook channels end with no secret, and an admin rotates the secret to get one. The migration's down file restores the `TEXT` columns empty. No migration comment holds a semicolon (golang-migrate splits on every `;`).

4. **Where encryption happens.** The API layer generates and encrypts, as it does for SSO client secrets (`internal/api/sso.go`), and the store stores bytes. `CreateNotificationChannel` and `RotateSigningSecret` take the encrypted value and the channel ID. Rotation still moves primary to secondary in one `UPDATE`, as today; ciphertexts move unchanged because the associated data does not name the slot.

5. **Where decryption happens.** `notify.ChannelWebhookConfig` takes the two keys and decrypts. The worker gets the keys from its config at construction; the channel test endpoint passes the server's keys. `ListChannelsForRule` and `ListChannelsForReport` stop selecting the secret columns if nothing reads them (to be confirmed during implementation).

6. **Webhook channels without a secret refuse delivery.** Today `webhook.go` sends an unsigned request when the secret is empty. After this change, a webhook-type channel with no secret, or one whose secret cannot be decrypted, fails the delivery with a permanent error that names the cause ("signing secret missing: rotate the channel secret" or "signing secret cannot be decrypted with the configured keys"). It never sends unsigned.

7. **Key missing at startup (decision, recommendation given).** `SSO_ENCRYPTION_KEY` is optional today; TOTP enrollment fails with a 500 when it is unset. Webhook channels would fail the same way. Recommendation: make the key required for `serve` and `worker`: config validation refuses to start without a valid 32-byte hex key, with an error that says how to generate one. `docker/compose*.yml`, `.env.example` and the docs get the variable. The alternative is to keep it optional and refuse webhook-channel creation with a clear `409`/`503` problem when it is unset. That keeps a half-working mode with a late failure. The key keeps its name: a rename to `ENCRYPTION_KEY` would better describe its use, but it is a separate change.

8. **Rotation.** `rotate-encryption-key` re-encrypts both columns (see item 5).

### Tests

- Store/API: after create and after rotate, the stored bytes are not the plaintext and decrypt to the returned secret with the channel's associated data; decrypting with another channel's ID fails.
- Delivery: signature verifies with the secret returned at creation; a channel whose secret was encrypted with the previous key still delivers when `SSO_ENCRYPTION_KEY_PREVIOUS` is set; a webhook channel with no secret fails permanently and sends no request (checked with an `httptest` server that counts requests).
- Config: `serve` and `worker` refuse to start without the key (if the recommendation is taken).

---

## 3. Refresh-token reuse inside the grace window (PLAN.md §7.1)

### What the code does

`refreshHandler` (`internal/api/auth.go`): a reused token more than 60 seconds after its first use increments `token_version` (theft, all sessions end). Inside 60 seconds, `refreshGrace` consumes the replacement if it is unused. If there is no unused replacement, it answers `401` without incrementing `token_version`. The original design treated that last case as theft.

### Recommendation: keep the code, record the decision

That case is reached in ordinary use:

- Three tabs refresh at once. Tab 1 consumes A and gets B. Tab 2 presents A inside the window and consumes B to get C. Tab 3 presents A: B is used, so there is no usable replacement. Under the original design, tab 3 would end every session on every device. That is the false alarm the grace window exists to prevent.
- Logout records the token as its own replacement. A refresh from another tab racing the logout lands in this case.

The extra protection from treating it as theft is small: anyone holding A within 60 seconds of its use can already take the grace path while B is unused. Proposal: change PLAN.md §7.1 to state this behaviour as decided, with the reason, and remove it from "Open work".

### Related fix: refresh is not atomic

`MarkRefreshTokenUsed` runs `UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $2 WHERE jti = $1` with no `used_at IS NULL` condition, after `refreshHandler` has read the row as unused. Two requests with the same unused token, at the same moment, both pass the read and both issue a new pair. The second overwrites `replaced_by_jti`, and two live refresh chains exist. An attacker who races the real user this way is never detected.

Fix: make the update conditional (`WHERE jti = $1 AND used_at IS NULL RETURNING jti`) and have the store return whether it marked the row. The new refresh-token row is inserted first, as today, so `replaced_by_jti`'s foreign key holds. If the mark fails because another request won, the handler deletes the row it just created and continues as a reuse of a used token (the grace path). The same applies to `refreshGrace` consuming the replacement.

Test: two concurrent refreshes with one token (goroutines with a barrier), run many times. Exactly one `issueRefreshPair` marks the row. The other answers through the grace path. Exactly one live, unused token exists at the end.

---

## 4. Ownership of watchlists, alert rules and reports (PLAN.md §7.3)

### What the code does

Any member can edit or delete any watchlist, alert rule or scheduled report in their org. The checks named "ownership" in `alert_rules.go` and `watchlists.go` (`ValidateWatchlistsOwnership`) confirm that a watchlist belongs to the org, not to a user. `watchlists`, `alert_rules` and `scheduled_reports` have no column that records who created them. Only `saved_searches` has `user_id` and checks it. The PLAN.md permission matrix ("as built") already shows member+ with full CRUD, and §7.3 says the original own/any split is not enforced.

### Options (Sam decides)

- **Enforce ownership.** Add `created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL` to the three tables (and an index on it, created concurrently). Members may update and delete only rows they created; admin and owner may change any row. Rows with `created_by IS NULL` (existing rows, or a deleted creator) are admin-only. API keys act as the user who created the key. Channel bindings on a rule or report follow the rule or report. Cost: one migration, a check in the update and delete handlers of the three resources and their channel-binding handlers, role × ownership tests, and SPA changes to hide edit controls a member cannot use.
- **Keep shared editing and record it.** Update PLAN.md §7.3 to state that watchlists, rules and reports are shared org resources that any member can edit, and close the item. Accidental or hostile edits by a member are traced by the audit log.

**Recommendation: keep shared editing.** Watchlists and alert rules are team assets. A team that wants to restrict edits can give people the `viewer` role. Ownership enforcement adds a permission dimension the SPA and API clients must handle, for a risk that is inside the org's own trust boundary. If Sam prefers enforcement, the design above is the starting point.

---

## 5. `rotate-encryption-key` and TOTP secrets (PLAN.md §7.4)

### What the code does

`rotateEncryptionKeys` (`cmd/cvert-ops/rotate.go`) re-encrypts only `sso_connections.client_secret_enc`. `mfa_credentials.secret_enc` (TOTP, associated data = user ID) uses the same key. After a rotation, TOTP sign-in keeps working only while `SSO_ENCRYPTION_KEY_PREVIOUS` stays set. If an operator removes it, as the command's help text says they may, every TOTP user is locked out.

### Proposed fix

Extend `rotateEncryptionKeys`, in the same transaction, to re-encrypt:

- `mfa_credentials.secret_enc` where it is not null, with associated data = `user_id`;
- the two webhook secret columns from item 2, with their associated data.

Rename the internal helper so it reads as "re-encrypt every encrypted column". Return a count per table, and print each count. Use the same pattern as today: read all rows first, then update each row and require exactly one affected row. The help text lists every column it covers, and says to wait at least `MFA_PENDING_TOKEN_TTL` after rotating before removing the previous key. In-flight TOTP enrollment tokens carry the secret encrypted under the key in use when they were issued.

The command also needs every running server to use the new current key before it runs. Otherwise a server still on the old key writes new rows under it. The help text says so. This is true of SSO secrets today too.

### Tests

Extend `cmd/cvert-ops/rotate_test.go`: seed an SSO connection, a TOTP credential, an email-OTP credential (null `secret_enc`) and a webhook channel with a secondary secret, all encrypted with the old key. Rotate. Each value decrypts with the new key alone and holds the same plaintext; the email-OTP row is untouched. Also check that a row that cannot be decrypted with either key rolls back the whole rotation.

---

## 6. Content-Security-Policy and HSTS (PLAN.md §18.3)

### What the code does

`internal/api/server.go` sets `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy` on every response. It sets no CSP, though the same origin serves the SPA. `docker/Caddyfile` sets no headers and says "Caddy adds HSTS automatically for all HTTPS sites". That comment is wrong: Caddy's documentation shows HSTS set with the `header` directive, and automatic HTTPS does not add it. The Go server never terminates TLS (no `ServeTLS` anywhere), so the reverse proxy is the only place that can send HSTS correctly.

### Proposed fix: CSP in the Go server

Add to the security-headers middleware:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

Reasons for each choice:

- The built SPA (`web/dist/index.html`) loads one module script and module preloads from `/assets/`, with no inline script, so `script-src 'self'` works.
- `style-src 'unsafe-inline'`: Vue `:style` bindings set styles through the CSSOM, which CSP does not restrict, but component libraries (reka-ui, vue-sonner) may add `<style>` elements or `style` attributes in markup. Inline styles cannot run script. To be checked: whether the SPA works with `style-src 'self'` alone; if so, drop `'unsafe-inline'`.
- `frame-ancestors 'none'` matches `X-Frame-Options: DENY`.
- The middleware sets the header before calling the next handler. huma's documentation page (`/api/v1/docs`) sets its own CSP with `Header().Set`, which replaces this value. That page loads Stoplight Elements from unpkg with subresource integrity. It keeps working, under huma's narrower policy.
- The Vite dev server (`:5173`) serves the SPA itself in development, so this header does not affect `npm run dev`.

`internal/doctor/checks.go` checks the three existing headers; add CSP to that check.

### Proposed fix: HSTS in Caddy

In `docker/Caddyfile`:

```
header Strict-Transport-Security "max-age={$HSTS_MAX_AGE:0}"
```

The default `0` is for the `localhost` default host: HSTS on `localhost` would force HTTPS for every other local development server in that browser. `max-age=0` tells a browser to forget any earlier HSTS for that host. A production deployment sets `HSTS_MAX_AGE=31536000` in `.env`, next to `CADDY_HOST`, `EXTERNAL_URL` and `COOKIE_SECURE`, as the Caddyfile header comment lists. `includeSubDomains` and `preload` are not set, because they affect hosts the operator may not control. Fix the false comment. Document in the deployment docs that an operator with their own TLS proxy must set HSTS there.

### Tests

- Middleware test: the CSP header is on an API response and on an SPA response, and the docs page has huma's CSP, not this one.
- Doctor check test for the new header.
- `docker/compose_test.go`: if it parses the Caddyfile, a test that the HSTS directive is present.
- A manual check of the built SPA under the policy (browser console free of CSP violations on the main pages), with the result recorded in the implementation log.

---

## Out-of-scope defects found during verification

These are not among the six. Each is reported to Sam and not fixed in this change unless he says so.

- **The encryption sentinel is never written.** `EncryptionSentinelCheck` (`internal/doctor/checks.go`) reads `system_settings` key `encryption_sentinel` and, when it is missing, says to run `serve` once. Nothing in the code writes that row, so the check always warns, and it never detects a wrong key.
- **Federated callbacks write no security events.** Covered by item 1 for the three callbacks.

## Order of work

Item 5 (rotation) after item 2 (webhook encryption), because it rotates item 2's columns. Item 3's race fix, item 6 and item 1 are independent. Items 3 (record the decision) and 4 wait for Sam.
