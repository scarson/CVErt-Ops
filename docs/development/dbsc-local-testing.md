# Testing DBSC Locally

How to run CVErt Ops on a development machine so that Chrome performs DBSC (Device Bound Session Credentials) against it, how to watch what Chrome does, and what each request and response of the exchange looks like as this implementation sends it. The last section covers the Go test helpers, which exercise the protocol without a browser.

Background documents:

- `dev/plans/2026-12-13-session-device-binding-design.md` — the design: why DBSC, and the server's session rules.
- `dev/plans/2026-12-13-dbsc-prototype-results.md` — what Chrome 158 and Edge 159 did against a prototype site on this host. Sections are cited below by question number (Q1 to Q14). Its wire examples use the prototype's paths and an `authorization` parameter; this implementation uses other paths and sends no `authorization` parameter, so use the examples in this document instead.
- `dev/plans/2026-12-13-dbsc-implementation-plan.md` — the implementation plan. Task 14 is the verification run that follows this runbook and records what Chrome and Edge do against CVErt Ops.

## Why the normal dev setup cannot test DBSC

Chrome reads DBSC headers only on responses received over TLS with a certificate it accepts. On `http://localhost` it ignores the registration header and sends nothing (results Q1). The usual setup in CLAUDE.md, "Dev Startup" (Vite on `http://localhost:5173`), therefore never exercises DBSC. The server also offers registration only when `COOKIE_SECURE` is true, and secure cookies need HTTPS.

The setup below serves the SPA and the proxied API from Vite over HTTPS with a self-signed certificate, and starts Chrome with a scratch profile that accepts that one certificate as valid without changing the system trust store.

Only Chrome on Windows and macOS and Edge on Windows register a DBSC session (PLAN.md §7.1, "Device-bound sessions (DBSC)", Limits). On Linux, Chrome receives the offer and sends nothing ("Troubleshooting" below); test on Windows or macOS.

## Setup

Start Postgres, load `.env` and run migrations as in CLAUDE.md, "Dev Startup", steps 1 to 4. Then:

### 1. Create the certificate

From the repository root, in Git Bash:

```bash
bash scripts/dev-tls-cert.sh
```

The script writes a self-signed certificate for `localhost` and `127.0.0.1` (valid 30 days) and its key to `.dev-tls/cert.pem` and `.dev-tls/key.pem` (ignored by git), and prints the certificate's pin: the base64 SHA-256 of its SubjectPublicKeyInfo. Later runs reuse the certificate and print the same pin; a certificate within a day of expiry is replaced, which changes the pin. Only the pin goes to stdout, so `PIN=$(bash scripts/dev-tls-cert.sh)` captures it. To start over, delete `.dev-tls/`. The script needs `openssl` on `PATH` (Git for Windows includes it) and prints openssl's error if generation fails.

The certificate is a server certificate only (`CA:FALSE`, extended key usage `serverAuth`), and its key is a plain, unencrypted file. Never import `cert.pem` into a system or browser trust store: the scratch profile's pin in step 4 is the only trust it needs.

### 2. Start the backend

In the terminal where `.env` is loaded (PowerShell):

```powershell
$env:COOKIE_SECURE = 'true'
$env:EXTERNAL_URL = 'https://localhost:5173'
go run ./cmd/cvert-ops serve
```

- `COOKIE_SECURE=true` marks the auth cookies `Secure`, and is one of the two conditions for offering registration.
- `DBSC_ENABLED` is the other condition. It defaults to `true`; check that `.env` does not set it to `false`.
- `EXTERNAL_URL` must be the origin the browser uses. When a proof carries an `aud` claim, the server compares it with `EXTERNAL_URL`, any trailing `/` removed, followed by the endpoint path (for example `https://localhost:5173/api/v1/auth/dbsc/refresh`). Chrome 158 does not send the claim (results Q2). A mismatch answers `503` and changes nothing, with an ERROR log on refresh and a WARN on registration (registration proofs are self-signed, so any account holder can send one), because it means `EXTERNAL_URL` is wrong, not that the browser is. OAuth redirect URIs are also built from `EXTERNAL_URL`.
- If `.env` sets `FRONTEND_URL=http://localhost:5173`, change it to `https://localhost:5173` before testing an OAuth sign-in: the server redirects there after the provider callback.

### 3. Start Vite over HTTPS

In a second terminal, from `web/`:

```powershell
$env:DEV_HTTPS_CERT = '../.dev-tls/cert.pem'
$env:DEV_HTTPS_KEY = '../.dev-tls/key.pem'
npm run dev -- --strictPort
```

`web/vite.config.ts` serves HTTPS when both variables name PEM files; relative paths resolve from `web/`. Setting only one of them stops Vite with an error that names the missing one. Without them Vite serves plain HTTP. Only the dev server reads the files: `vite build`, `vite preview` and Vitest ignore both variables. The variables have no `VITE_` prefix, so Vite does not expose them to the SPA's code. The proxy from `/api` to `http://localhost:8080` is the same in both modes, so the browser sees one origin, `https://localhost:5173`, and the backend keeps serving plain HTTP.

Check that Vite reports `https://localhost:5173/`. `--strictPort` makes Vite stop if port 5173 is busy, instead of picking another port that `EXTERNAL_URL` would not match; stop whatever holds 5173.

### 4. Start Chrome with a scratch profile

Never use your own Chrome profile for this. Use a new, empty directory as the profile for each run, and delete it afterwards.

> **Warning: a browser started this way is less safe than a normal one.**
>
> - Sign in to no real third-party account in the scratch profile. For an OAuth sign-in, use a test account at the provider.
> - Browse only `https://localhost:5173` in it.
> - `--ignore-certificate-errors-spki-list` makes Chrome accept the certificate with that key for any host name, not only `localhost`, and the key is a plain file in `.dev-tls/`.
> - `--remote-debugging-port` lets any local process drive the browser and read everything in the profile, cookies included. Add it only while you inspect the session, and leave it out otherwise.
> - Close Chrome when you are done, and delete the profile directory.
> - Do not do this on a shared or multi-user host.

On Windows (PowerShell):

```powershell
$profileDir = Join-Path $env:TEMP ('cvert-dbsc-chrome-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
& 'C:\Program Files\Google\Chrome\Application\chrome.exe' `
  --user-data-dir=$profileDir `
  --ignore-certificate-errors-spki-list=<pin from step 1> `
  --no-first-run `
  https://localhost:5173
```

After you have closed Chrome:

```powershell
Remove-Item -Recurse -Force $profileDir
```

If the removal fails because files are in use, Chrome is still running.

On macOS (Terminal):

```bash
profileDir="$(mktemp -d -t cvert-dbsc-chrome)"
'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
  --user-data-dir="$profileDir" \
  --ignore-certificate-errors-spki-list=<pin from step 1> \
  --no-first-run \
  https://localhost:5173
rm -rf "$profileDir"   # after Chrome has closed
```

- `--ignore-certificate-errors-spki-list` makes Chrome treat the certificate with that pin as fully valid, which is what DBSC needs. Chrome honours it only together with `--user-data-dir`. Clicking through a certificate warning is not enough: the response is still not received with a valid certificate, and Chrome ignores its DBSC headers.
- The commands leave out the DevTools protocol endpoint. Add `--remote-debugging-port=9222` only when you inspect the session through the DevTools protocol ("Inspecting the session" below), and start the next run without it (see the warning above). Chrome ignores the flag for the default profile directory, which is another reason the scratch profile is required.
- Add `--headless` to run without a window. Headless Chrome 158 registered, refreshed and terminated sessions as a visible window did (results Q1). A headless browser has to be driven through the DevTools protocol, so it also needs `--remote-debugging-port`; see "Signing in without a window" below.
- Edge works the same way with `msedge.exe` (results Q12).
- A fresh profile also resets Chrome's signing quota ("Timing" below).

### 5. Sign in

Sign in with a password in the SPA. After sign-in the SPA calls `GET /api/v1/auth/me`; that response carries the registration offer, and Chrome sends the registration request within about 200 ms for ES256 (results Q4). The session is confirmed at its first DBSC refresh, which comes when the bound access cookie has 120 seconds or less to live, about 8 minutes after registration, or earlier if the cookie is missing.

#### Signing in without a window

With `--headless`, open `https://localhost:5173` through the DevTools endpoint and run the SPA's requests in the page with `Runtime.evaluate`, so they come from the site's origin as the SPA's do:

```js
await fetch('/api/v1/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Requested-By': 'CVErt-Ops' },
  body: JSON.stringify({ email: '<dev user>', password: '<dev password>' }),
})
await fetch('/api/v1/auth/me', { headers: { 'X-Requested-By': 'CVErt-Ops' } })
```

Use a development account, never real credentials.

## Inspecting the session

### Through the DevTools protocol

This is the method the prototype used and verified (results Q14). Chrome has no `chrome://` page for DBSC.

1. Start Chrome with `--remote-debugging-port=9222` added to the command of setup step 4. Read `http://127.0.0.1:9222/json/list` and take a page target's `webSocketDebuggerUrl`.
2. Over that WebSocket, with any DevTools protocol client, send `Network.enable` and then `Network.enableDeviceBoundSessions` with `{"enable": true}`.
3. Record the events:
   - `Network.deviceBoundSessionsAdded` arrives at once with the profile's existing sessions, and again as sessions are added: each with its key (site and session identifier), refresh URL, inclusion rules, cookie cravings and expiry date.
   - `Network.deviceBoundSessionEventOccurred` reports every registration, challenge, refresh and termination, with `succeeded`, the session identifier, and one details object. Failed HTTP exchanges also name the failing request and its status; invalid instructions give only the result name.

In the prototype's recordings, a page target that enabled these events also received events for sessions registered from other tabs of the same profile.

Detail objects and result values seen in the prototype's recordings (Chrome 158):

| Details object | Field | Values seen |
|---|---|---|
| `creationEventDetails` | `fetchResult` | `Success` (with `newSession`), `PersistentHttpError`, `TransientHttpError`, `InvalidConfigJson`, `InvalidSessionId`, `MissingScope` |
| `challengeEventDetails` | `challengeResult` | `Success` (with the challenge), `NoSessionMatch` |
| `refreshEventDetails` | `refreshResult` / `fetchResult` | `Refreshed` / `Success`; `FatalError` / `ServerRequestedTermination`; `FatalError` / `InvalidSessionId`; `ServerError` / `TransientHttpError`; `Unreachable` / `NetError`; `SigningQuotaExceeded` / `SigningQuotaExceeded` |
| `terminationEventDetails` | `deletionReason` | `ServerRequested`, `InvalidSessionParams` |

`refreshEventDetails` also has `wasFullyProactiveRefresh`: `true` for a background refresh that did not hold a request.

Against CVErt Ops, every registration also produces a `challengeEventDetails` event with `challengeResult` `NoSessionMatch`, just before the `creationEventDetails` event that creates the session. It reports the advance challenge in the registration response's `Secure-Session-Challenge` header (exchange step 3), which arrives before Chrome has created the session it names. It is harmless: the new session stores that challenge as its `cachedChallenge` and uses it at its first refresh. The verification run saw this at every registration (`dev/plans/2026-12-13-dbsc-prototype-results.md`, "What Chrome stored at registration").

For CVErt Ops, expect the new session's `refreshUrl` to be `https://localhost:5173/api/v1/auth/dbsc/refresh`, its inclusion rules to have origin `https://localhost:5173`, `includeSite: false`, and exclusions for `/assets/` and for the refresh URL (Chrome adds that one; under Vite the scripts are not under `/assets/`, exchange step 3), and one cookie craving for `access_token` with path `/`, `secure`, `httpOnly` and `sameSite` `Lax`. The verification run against CVErt Ops observed these values at every registration, ten in Chrome and one in Edge, with an expiry 400 days ahead and the advance challenge as `cachedChallenge` (`dev/plans/2026-12-13-dbsc-prototype-results.md`, "What Chrome stored at registration").

### Through DevTools

The DevTools Application panel is built on the same protocol and may show the sessions, but it was not inspected in the prototype. Confirm it against the protocol events before relying on it.

### On the server

- The backend log has a warning for each registration proof (`dbsc register: proof refused`) or refresh proof (`dbsc refresh: proof refused`) that fails verification, a warning for a registration whose `Sec-Fetch-Mode` is not `no-cors` (`dbsc register: Sec-Fetch-Mode is not no-cors`), a warning for a registration proof whose `aud` is not this server's URL (`dbsc register: proof aud is not EXTERNAL_URL`; a warning, because a registration proof is signed with a key its sender chose, so any account holder can send one), an error for such a refresh proof (`dbsc refresh: proof aud is not EXTERNAL_URL`; it is signed with the session's stored key), and an error for each store failure or deadline on the DBSC endpoints. A store failure while making the offer on `/auth/me` logs the warning `me: offer dbsc registration` and leaves the header out. A refused registration (missing, unparseable or unusable refresh cookie, newer session, used or expired challenge, ended session, already registered, or a user who is disabled or whose token version changed) answers `400` without a log line. The log never contains a proof, a challenge or a cookie value.
- The metrics server (`http://localhost:9090/metrics` by default, `METRICS_PORT`) counts every DBSC response in `cvertops_dbsc_requests_total{endpoint="register"|"refresh", outcome=...}`. Outcomes: `accepted` (`200` that sets a cookie), `terminated` (`200` termination instructions), `challenge` (`403`), `temporary` (`429` and every `5xx`, an `aud` mismatch included) and `refused` (`400`).
- A refresh proof that fails verification records the security event `auth.dbsc_proof_invalid` (severity warning, with the session identifier).

## The exchange on the wire

All paths are under `EXTERNAL_URL`. The session identifier is the UUID of the server's `browser_sessions` row, which is also the `sid` claim of the access token. Challenges are 32 random bytes, base64url without padding (43 characters), and each is accepted once. JSON bodies are shown formatted; member order is not significant.

### 1. Registration offer

On `GET /api/v1/auth/me`, when DBSC is active (`DBSC_ENABLED` and `COOKIE_SECURE` both true), the access token names a session, the session is live and has no registered key (or was registered at least 20 minutes ago and never confirmed), and the session was not offered registration in the last 2 minutes:

```http
HTTP/1.1 200 OK
Secure-Session-Registration: (ES256 RS256);path="/api/v1/auth/dbsc/register";challenge="<challenge>"
```

ES256 is listed first because Chrome takes the first algorithm its key provider supports (results Q4). There is no `authorization` parameter: registration finds its session from the challenge. The challenge is usable for 5 minutes. A store error leaves the header out and `/auth/me` still answers normally.

### 2. Registration request (Chrome)

```http
POST /api/v1/auth/dbsc/register
Origin: https://localhost:5173
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: empty
Content-Length: 0
Cookie: access_token=<jwt>; refresh_token=<token>
Secure-Session-Response: <proof JWT>
```

The body is empty and there is no `X-Requested-By`; the CSRF middleware exempts both DBSC paths, which check `Sec-Fetch-Site` and verify proofs instead. The refresh cookie comes along because its path, `/api/v1/auth`, covers the DBSC endpoints, and registration requires it:

- `Sec-Fetch-Mode` must be `no-cors`, or the registration answers `400`. A POST that page script makes carries `Secure-Session-Response` only in mode `cors` or `same-origin`, so this keeps script that read the challenge from `/auth/me` from registering a key of its own. For the same reason, a registration sent by hand from the DevTools console is refused.
- The registering session is the one the signed challenge was issued to, never the one a cookie names.
- The refresh cookie must be a token of that session that `/api/v1/auth/refresh` would still honour: unused, or used at most 30 seconds ago (its grace window) with a replacement that exists in the same session and is unused. A missing, unparseable or expired refresh cookie answers `400` before the proof is checked; another session's token, a token used longer ago, or a token whose replacement is missing or already used answers `400` and leaves the challenge unused. The registration only refuses such a token: it does not treat it as reuse, which `/api/v1/auth/refresh` detects when the token is presented there. Without this rule, anyone holding only the access cookie could read the offered challenge from `/auth/me` and bind the session to their own key.
- If the access cookie is unexpired and names another session that is live and was created after the registering one, a sign-in has replaced the registering session in this browser. The registration answers `400`, so its response cannot set the older session's cookie over the newer one.

The proof JWT, decoded:

```json
{"alg": "ES256", "typ": "dbsc+jwt", "jwk": {"kty": "EC", "crv": "P-256", "x": "<x>", "y": "<y>"}}
{"jti": "<challenge>"}
```

For RS256 the `jwk` is `{"kty": "RSA", "n": "<n>", "e": "AQAB"}`. Chrome 158 sends no `aud` claim (results Q2).

The server accepts EC keys on P-256 only, and RSA keys with a modulus of 2048 to 4096 bits and exponent exactly 65537 (`AQAB`); any other key, or a `jwk` that carries a private-key member, is a refused proof (`400`). It stores the canonical JWK re-encoded from the parsed key, with only `kty`, `crv`, `x` and `y`, or `kty`, `n` and `e`; other members of the browser's `jwk` header are dropped.

### 3. Registration response

Accepted:

```http
HTTP/1.1 200 OK
Set-Cookie: access_token=<jwt>; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax
Secure-Session-Challenge: "<next challenge>";id="<session id>"
Content-Type: application/json
Cache-Control: no-store

{
  "session_identifier": "<session id>",
  "refresh_url": "/api/v1/auth/dbsc/refresh",
  "scope": {
    "include_site": false,
    "scope_specification": [
      {"type": "exclude", "path": "/assets/"}
    ]
  },
  "credentials": [
    {"type": "cookie", "name": "access_token", "attributes": "Path=/; HttpOnly; SameSite=Lax; Secure"}
  ]
}
```

- The access cookie now has the bound lifetime, 10 minutes, and names the session.
- `Secure-Session-Challenge` sends the first refresh challenge in advance, so the first refresh can be signed in one round trip.
- The refresh cookie is not touched: the session keeps renewing through `/api/v1/auth/refresh` until its first DBSC refresh confirms it.
- `scope` has no `origin`; Chrome defaults it to the registration request's origin.
- The scope covers the whole origin except `/assets/` and the refresh URL. `/assets/` is where the production build puts its scripts and styles. The Vite dev server serves them from other paths, `/src/`, `/node_modules/.vite/` and `/@vite/client`, which are inside the scope: under Vite, a missing or expired bound cookie holds those requests for a refresh too, as it holds API requests.

Refused: `400` with an RFC 9457 problem body for a request that is not same-origin, a `Sec-Fetch-Mode` other than `no-cors`, a missing or unusable refresh cookie, an access cookie of a newer live session, a proof that fails verification, a session already confirmed or registered less than 20 minutes ago, a challenge that is unknown, used, expired, or belongs to an ended session, or a user who is disabled or whose token version changed (the server also ends that session, reason `user_state`). Chrome ends the registration attempt. `429` with `Retry-After: 60` (the DBSC per-IP limit, "Rate limits" below), `503` (store error, the 5-second deadline, or an `aud` that does not match `EXTERNAL_URL`) and `500` (a token-signing failure) are temporary, but Chrome does not retry a failed registration (results Q3); the next `/auth/me` after the offer interval offers again.

### 4. Refresh request without a proof (Chrome)

When the bound cookie is missing or expired, Chrome holds the in-scope request and refreshes first; when it has 120 seconds or less to live, Chrome refreshes in the background. If Chrome holds no challenge for the session, the first request carries no proof. Chrome does not keep its cached challenge across a browser restart, so the first refresh after a restart always carries no proof and takes the `403` round trip of step 5. The verification run observed this after killing and restarting the browser (`dev/plans/2026-12-13-dbsc-prototype-results.md`, "The 403 challenge exchange (Chrome)").

The request without a proof:

```http
POST /api/v1/auth/dbsc/refresh
Origin: https://localhost:5173
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: empty
Content-Length: 0
Sec-Secure-Session-Id: <session id>
```

### 5. Challenge response

```http
HTTP/1.1 403 Forbidden
Secure-Session-Challenge: "<challenge>";id="<session id>"
Cache-Control: no-store
```

The body is empty. Chrome signs the challenge and sends the request again.

### 6. Refresh request with a proof (Chrome)

The same request as in step 4, plus:

```http
Secure-Session-Response: <proof JWT>
```

Decoded, with no `jwk` in the header:

```json
{"alg": "ES256", "typ": "dbsc+jwt"}
{"jti": "<challenge>"}
```

With the challenge sent in advance (steps 3 and 7), this is the first and only request of the refresh.

### 7. Renewal response

```http
HTTP/1.1 200 OK
Set-Cookie: access_token=<jwt>; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax
Set-Cookie: refresh_token=; Path=/api/v1/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax
Secure-Session-Challenge: "<next challenge>";id="<session id>"
Cache-Control: no-store
```

The body is empty. The first renewal confirms the session and retires its refresh tokens; from then on the session renews only through DBSC. Every renewal, not only the first, carries the second `Set-Cookie`, which clears the refresh cookie: a browser that lost the confirming response, or stored a late `/api/v1/auth/refresh` response, would otherwise still hold a retired refresh cookie. A pre-confirmation refresh cookie presented to `/api/v1/auth/refresh` afterwards gets `401`.

A proof for a used or unknown challenge gets the `403` of step 5 with a fresh challenge, not termination. Chrome resends its cached proof for the last challenge it saw (results Q5), so this happens in normal use. The same answer goes to a proof whose session's key was replaced during the request.

A proof whose `aud` does not match `EXTERNAL_URL` plus `/api/v1/auth/dbsc/refresh` gets `503` and an ERROR log line, and nothing changes on the server. Chrome treats it as temporary, so every refresh fails the same way until `EXTERNAL_URL` is corrected.

### 8. Termination response

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"session_identifier": "<Sec-Secure-Session-Id value>", "continue": false}
```

Chrome deletes its session (results Q7). The server answers this when:

- `Sec-Secure-Session-Id` is not a UUID, or names no session;
- the session has ended (logout, sign-in, user state) or expired after idling;
- the session is live but has no registered key (the server session keeps its refresh token, which keeps working);
- the proof fails verification against the stored key: `auth.dbsc_proof_invalid` is recorded and a warning logged, but the server session is not ended, because anyone who knows the session identifier can send an invalid proof. A session whose browser holds no valid key cannot renew through DBSC; once confirmed it has no refresh token either, so it idle-expires;
- the proof verifies and consumes an unused challenge of the session, and the request carries an unexpired access cookie of another session that is live and was created after the refreshing one: a sign-in has replaced the refreshing session in this browser, so the renewal ends it (reason `sign_in`) under the session lock instead of renewing it, and its late refresh cannot overwrite the newer sign-in's cookie (results Q9). The rule applies only after the challenge is consumed, so only a fresh proof by the session's own key can end it this way: a refresh of the older session without a proof gets the `403` challenge of step 5, a replayed proof for a used challenge gets a `403` with a fresh challenge and ends nothing, and the signed request for the fresh challenge is terminated;
- the user is disabled or the user's token version changed (session ended, reason `user_state`).

## Timing

- **Bound cookie lifetime: 10 minutes** (`boundAccessTokenTTL`, `internal/api/browser_session.go`). An unbound session's access cookie lives 15 minutes.
- **Proactive refresh at 120 seconds.** Chrome refreshes in the background once the bound cookie has 120 seconds or less to live, so a busy session refreshes about every 8 minutes (results Q5).
- **Signing quota: 6 signatures per site per 9 minutes**, registrations included. When it is used up, a refresh fails as temporary (`SigningQuotaExceeded`) and a registration offer produces no request at all (results Q3, Q5). Repeated sign-ins and registrations during testing use it up quickly; wait, or start a fresh scratch profile.
- **Offers** at most once per 2 minutes per session; a registration challenge is usable for 5 minutes; a session registered but unconfirmed for 20 minutes is offered registration again.
- **Refresh challenges** are usable for 15 minutes, longer than the bound cookie, so a challenge sent in advance is still valid at the next refresh. The server keeps at most five unused refresh challenges per session and deletes older ones when it issues another.
- **Request deadline: 5 seconds.** Each DBSC request answers `503` once its store work takes longer. Chrome holds the user's request for up to 20 seconds per refresh request (results Q8).

## Rate limits

The DBSC endpoints have their own limiters (`dbscIPRate` and the constants beside it, `internal/api/dbsc.go`). DBSC requests do not spend the sign-in limiter's budget, and sign-in attempts do not spend the DBSC budget.

- **Per client IP, both endpoints together: 300 requests a minute, burst 100.** Checked after the `Sec-Fetch-Site` check, before anything else.
- **Per session identifier and client IP, refresh only: one request per 10 seconds, burst 10.** Checked once `Sec-Secure-Session-Id` parses as a UUID, before any store read. The client IP is part of the key, so someone who knows a session identifier cannot hold the session's own browser at `429` from another address; the per-IP limit bounds the total from each address. Chrome signs at most 6 times per 9 minutes, so a real browser stays well below it.

Past either limit the endpoint answers `429` with `Retry-After: 60`, which Chrome treats as temporary: the held request goes on without the bound cookie and the session stays. Through the Vite proxy every request reaches the backend from the loopback address, so in this setup all local browsers share one per-IP budget.

Sign-in and `POST /api/v1/auth/refresh` go through the sign-in limiter instead (`checkAuthRateLimit`, `internal/api/ratelimit.go`; the limiter is built in `NewServer`, `internal/api/server.go`): 10 requests a minute per client address, burst 10, shared with the other sign-in, registration, MFA and password-reset endpoints. Through the Vite proxy all local profiles share that budget too. Opening the SPA, the `/login` page included, calls `GET /api/v1/auth/me`, and without a valid access cookie its `401` makes the SPA call `POST /api/v1/auth/refresh`. Opening the SPA in many scratch profiles at once can therefore use up the budget, and sign-in then answers `429` until it refills.

## Status codes

What Chrome does with each response decides the browser session's fate. From the prototype (results Q7, Q8), observed in Chrome 158 unless marked:

| Response | Chrome | This implementation sends it for |
|---|---|---|
| `200` with `Set-Cookie` | success | an accepted registration or renewal |
| `200` with termination JSON | deletes the session | the cases in exchange step 8, the termination response |
| `200` with an empty body and no cookie | counts as success | never: a refusal must not look like this |
| `403` with `Secure-Session-Challenge` | signs the challenge and retries | a refresh without a proof, or with a proof for a used or unknown challenge |
| `400` | ends the session or the registration attempt | a request that is not same-origin, a refresh without `Sec-Secure-Session-Id`, a refused registration (exchange step 3, the registration response) |
| `429`, `5xx` | temporary: the held request goes on without the cookie and the session stays | the DBSC rate limits (`429`, `Retry-After: 60`), store errors, the deadline and an `aud` that does not match `EXTERNAL_URL` (`503`), a token-signing failure, an unexpected store result or a response that cannot be encoded (`500`) |
| other `3xx` and `4xx`, `407` | from Chromium source, not observed: other `3xx` and `4xx` end the session, `407` is temporary | never |

Chrome follows redirects and judges the final response (Chromium source, not observed). A registration that fails is not retried.

## Troubleshooting

- **No `Secure-Session-Registration` header on `/auth/me`.**
  - `COOKIE_SECURE` is not `true`, or `DBSC_ENABLED` is `false`: either one switches the offer off. `GET /api/v1/admin/config` (site admins only) shows both, as `cookie_secure` and `dbsc_enabled`.
  - The session was offered registration in the last 2 minutes, or is already confirmed or registered less than 20 minutes ago. Sign in again for a new session.
  - The access token carries no session (`sid` claim). Sign in again.
- **The header is there but Chrome sends no registration request.**
  - The page is on `http://localhost`. DBSC never works over plain HTTP, `localhost` included.
  - The browser is Chrome on Linux, or another browser that does not register (only Chrome on Windows and macOS and Edge on Windows do, PLAN.md §7.1, "Device-bound sessions (DBSC)", Limits). It ignores the offer, and the session keeps renewing through refresh-token rotation. Nothing on the server can change this; test on Windows or macOS.
  - Chrome does not accept the certificate: it was started without `--ignore-certificate-errors-spki-list`, without `--user-data-dir`, or with a pin from a certificate that has since been regenerated. Rerun `bash scripts/dev-tls-cert.sh` and compare its pin with the flag. A certificate warning page in the browser means the certificate is not accepted.
  - The signing quota is used up (6 signatures per 9 minutes). Start a fresh scratch profile.
- **Registration refused (`400`): refresh cookie missing.** Registration requires the session's `refresh_token` cookie (exchange step 2, the registration request). Chrome sends it because its path, `/api/v1/auth`, covers the register endpoint; if it is missing, check in DevTools that sign-in set it and that nothing deleted it. A token of another session, or one used (rotated by `/api/v1/auth/refresh`) more than 30 seconds earlier, is refused the same way. None of these refusals is logged.
- **Registration answers `400` for another reason.** The backend log names the reason for a proof that fails verification (an unsupported key included), and for a request whose `Sec-Fetch-Mode` is not `no-cors` (`dbsc register: Sec-Fetch-Mode is not no-cors`): page script sent it, or a browser that uses another mode. These are refused without a log line: a request that is not same-origin, a challenge more than 5 minutes old or already used, an ended session, a session already confirmed or registered less than 20 minutes ago, an access cookie of a newer live session (a sign-in after the offer), and a user who is disabled or whose token version changed (the server also ends that session, reason `user_state`).
- **Every refresh answers `503`, with `proof aud is not EXTERNAL_URL` in the log.** Chrome is sending an `aud` claim and `EXTERNAL_URL` is wrong: it must be the origin in the browser's address bar, `https://localhost:5173` here. Nothing changes on the server, and the session stays in Chrome, but it never renews; fix `EXTERNAL_URL` and restart the backend. Registration fails the same way, with `dbsc register: proof aud is not EXTERNAL_URL`.
- **Refresh answers termination at once.** The session ended on the server (logout, or a sign-in in the same browser), or the database was reset. A refresh proof that fails verification also terminates Chrome's session, with a `dbsc refresh: proof refused` warning and an `auth.dbsc_proof_invalid` event, but leaves the server session live. Sign in again.
- **Vite does not start.** Only one of `DEV_HTTPS_CERT` and `DEV_HTTPS_KEY` is set (the error names the missing one), a path is wrong (relative paths resolve from `web/`), or port 5173 is busy and `--strictPort` stopped Vite.

## Protocol work without a browser: the Go test helpers

`internal/api/dbsc_testhelpers_test.go` has helpers that play Chrome's side of the protocol. Use them to develop or debug the server side; they need Docker for the test database, like the other `internal/api` tests.

- `newDBSCServer(t, db, opts)` starts a TLS `httptest` server on the production router (`srv.Handler()`), so routing, CSRF and the global middleware apply. `COOKIE_SECURE` and `DBSC_ENABLED` are on unless `dbscServerOptions` turns them off, `EXTERNAL_URL` is the server's own URL, and `opts.deadline` replaces the 5-second deadline. Other options record security events in the test database (`events`), append a suffix such as `/` to `EXTERNAL_URL` (`externalURLSuffix`), give the per-IP DBSC limiter a refill of one request per hour so a test can drain it (`frozenIPLimit`), and set `TRUSTED_PROXIES` so requests can name their client address in `X-Forwarded-For` (`trustedProxies`).
- `newDBSCBrowser(t, ts, "ES256")` (or `"RS256"`) returns a `dbscBrowser` with a fresh software key and a cookie jar. Its DBSC requests carry the headers Chrome sends (results Q10): the test server's `Origin`, `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Dest: empty`, an empty body, and no `X-Requested-By`.
- `signIn`, `me` and `offer` act as the SPA; `offer` returns the challenge of the registration offer. `register` sends a registration signed for a challenge. `refresh` sends a refresh with or without a proof, and `signedRefresh` signs the challenge the browser holds. Each DBSC response's `Secure-Session-Challenge` is recorded, as Chrome records it. `proof` signs a proof directly, `accessClaims` and `refreshToken` read the jar, `setAccessToken` replaces the access cookie (for the newer-session rule), and `setRefreshToken` replaces or removes the refresh cookie (for the registration's refresh-cookie rule). The fields `signAudience` and `audience` add an `aud` claim to proofs, and `jwkExtra` adds members to the registration proof's `jwk` header.

`dbsc_test.go` adds helpers built on these:

- `signedInDBSCBrowser(t, ctx, b, email)` creates a user and signs it in with the browser. It returns the user's ID and the session's ID.
- `registeredDBSCBrowser(t, ctx, b, email)` also registers the session with the browser's key. It fails the test unless the registration answers `200` and leaves the browser holding that session's identifier and an advance refresh challenge.
- `requireRenewal(t, ctx, db, reply, userID, sessionID)` fails the test unless a refresh response renews the session: `200` with an empty body, `Cache-Control: no-store`, an `access_token` cookie with the bound lifetime signed for the session, the user and the user's current token version, and a next challenge naming the session, stored unused. A termination response is also `200`, but has a JSON body and no cookie, so it fails this check. It returns the `refresh_token` cookie the response sets, which a renewal clears.
- `requireTermination(t, reply, sessionIdentifier)` is the opposite check: `200` with exactly the termination JSON, no cookie and no challenge.

A minimal registration and first refresh in package `api`, written out. Checking only for `200` would also pass on termination:

```go
db := testutil.NewTestDB(t)
_, ts := newDBSCServer(t, db, dbscServerOptions{})
b := newDBSCBrowser(t, ts, "ES256")
userID, sessionID := registeredDBSCBrowser(t, ctx, b, email) // fails unless registration succeeds
requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID) // fails on termination or any other answer
```

The tests in `internal/api/dbsc_test.go` cover each case of the exchange above; run them with `go test ./internal/api -run 'TestDBSC|TestMe_' -count=1`. The helpers model the requests, not Chrome's decisions: they do not apply the signing quota, the 120-second proactive refresh, scope rules, or what Chrome does with each status code. Those come only from a real browser.
