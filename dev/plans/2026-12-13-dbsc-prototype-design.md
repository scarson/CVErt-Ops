# DBSC prototype against Chrome on this host: design

Date: 2026-12-13. Branch: `claude/dbsc-prototype-design`, from `dev` at `558e8b3d`. No production code.

This is the one-day prototype that the device-binding design spike asks for before any DBSC implementation plan: `dev/plans/2026-12-13-session-device-binding-design.md` (recommends Device Bound Session Credentials, not DPoP; sets out the session design DBSC needs and the decisions for Sam). That document is the authority for the design and its reasoning; this one says what the prototype must establish, how, and what it produces. Sam approved running the prototype on 2026-12-13.

## Purpose

Settle, against real Chrome on this Windows host, the points the specification drafts and documentation leave open, so the implementation plan rests on observed behaviour. The prototype is a throwaway test site, not CVErt Ops code: it exercises the protocol and the lifecycle rules of the design spike, and its result is a findings document.

## Environment (observed 2026-12-13, about 22:30 UTC)

- **TPM:** present, version 2.0, AMD firmware TPM (manufacturer version 6.33.0.6), initialized and ready (`tpmtool getdeviceinformation`). Whether it supports ECDSA P-256 for Chrome's key provider is a prototype question (Q4).
- **Chrome:** 158.0.8127.109 at `C:\Program Files\Google\Chrome\Application\chrome.exe`. Edge 159.0.4402.55.
- **Playwright MCP:** drives installed Chrome with its own persistent profiles under `%LOCALAPPDATA%\ms-playwright-mcp\` (one was `mcp-chrome-2b95bc1` in the design spike's key-storage test). Whether Chrome under Playwright automation performs DBSC is itself a question (Q1).
- **Sam's own Chrome profile** (`%LOCALAPPDATA%\Google\Chrome\User Data`) is never used: every test runs in a Playwright profile or a scratch `--user-data-dir`.

## Where Chrome's behaviour is defined

The drafts differ from each other and from Chrome's guide, so Chromium's source is the reference for what Chrome accepts. All under [`net/device_bound_sessions/`](https://chromium.googlesource.com/chromium/src/+/main/net/device_bound_sessions/) on Chromium `main` (read 2026-12-13):

- `registration_fetcher_param.cc`: the `Secure-Session-Registration` response header and its parameters `challenge`, `path`, `authorization`, `provider_key`, `provider_url`, `provider_session_id`, and `aik_required` (honoured only when the `DeviceBoundSessionsForSingleSignOn` feature is on).
- `session_challenge_param.cc`: the `Secure-Session-Challenge` header and its `id` parameter.
- `session_binding_utils.cc`: the JWT Chrome signs. Header `alg`, `typ` `dbsc+jwt`, and `jwk` (registration only); payload `aud`, `jti` (the challenge) and `authorization` if one was given. With `aik_required`, an outer `dbsc+aik` JWT carries an `att` claim with a TPM or Secure Enclave attestation statement. The same file names the `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` values Chrome sets, and a `/.well-known/device-bound-sessions` path used for key sharing.
- `session_json_utils.cc`: the session instructions JSON. Keys read: `session_identifier` (required, non-empty, must match on refresh), `continue`, `refresh_url`, `scope` (`origin`, `include_site`, `scope_specification` with `type`), `credentials` (`type`, `name`), `allowed_refresh_initiators`, and for the SSO variant `provider_origin`, `registering_origins`, `relying_origins`.
- Request headers seen in the sources: `Secure-Session-Response` (carries the JWT), `Sec-Secure-Session-Id`, `Secure-Session-Skipped`, `Secure-Session-GenerateKey`.

## Questions the prototype answers

From the design spike's "Recommendation" section, plus what reading Chromium's source added:

1. **Does Chrome 158 perform DBSC for an arbitrary site** (no enrolment), and does it under Playwright automation? If not under automation, does it in a scratch-profile Chrome started by hand?
2. **Exact syntax Chrome accepts now:** the registration header, the JWT (claims, `aud` value, algorithm chosen), the session instructions (including how cookie `attributes` are written), and the challenge header.
3. **Registration offered on `/auth/me`-style responses:** does Chrome act on the header on a `fetch` response, and on a 302 response?
4. **Algorithm:** which of ES256 and RS256 does this TPM give Chrome, when both are offered, and when only one is?
5. **Confirmation at the first refresh:** cookie expiry triggers a refresh; the 403-with-challenge round trip; a challenge sent in advance on a successful response.
6. **Rejected instructions:** if the registration response is malformed or refused, what does Chrome keep (cookies set on that response, retries)? This is the case the design's confirmation step exists for.
7. **Termination:** `continue: false` with and without `session_identifier` (Chromium source says without is an error); `Clear-Site-Data: "cookies"`; what the page sees afterwards.
8. **Temporary failures:** a 5xx, a timeout and a 429 from the refresh endpoint. Is the held request sent without the cookie? Does a later request renew?
9. **Logout and re-sign-in:** logout while the bound cookie is expired; a new sign-in while an earlier session is registered; two sessions naming the same cookie; a delayed confirmation response arriving after a newer sign-in.
10. **Origin headers:** the `Origin` and `Sec-Fetch-Site` values on Chrome's registration and refresh requests, to check the design's proposed same-site refusal. Whether the requests carry the bound cookie (they meet `csrfProtect`, which refuses unsafe requests with the access cookie but without `X-Requested-By`).
11. **`aik_required`:** ignored on this Chrome (feature off), or honoured with an attestation statement? If honoured, what format.
12. **Edge 159:** repeat questions 1, 2, 4 and 5.
13. **Profile copy on the same host:** copy a profile with a confirmed session to a new directory and start Chrome on it. Chrome's TPM keys are stored as blobs that only the TPM that created them can load, so a copy on the same machine may still refresh; that would not contradict the design, but it means this host cannot demonstrate the cross-device case. Record what happens and what Chrome stores for the key.
14. **Inspection:** whether Chrome exposes DBSC state (DevTools Application panel, a `chrome://` internals page) for debugging.

## Approach

- **A standalone Go test site**, not CVErt Ops: one `package main` in its own Go module at `dev/prototypes/dbsc/` (its own `go.mod`, so `go build ./...`, `go test ./...` and `golangci-lint run` of the main module do not include it). It serves `http://localhost:<port>`: localhost counts as a secure context, and DBSC allows it for testing. State is in memory.
- **Endpoints**, modelled on the design spike's server changes: a sign-in that sets an access cookie (short `Max-Age`, for example 60 seconds, to make refreshes frequent) and a refresh cookie, and creates a session record with an `sid`; a `/me` that sends the registration header for an unregistered session; the registration endpoint; the refresh endpoint (challenge, proof, confirmation, renewal, termination); logout; and a page that calls `/me` and an authenticated endpoint on a timer so refreshes happen. Switches (query parameters or an admin endpoint) make the server misbehave on purpose for questions 6 to 9: malformed instructions, termination with or without `session_identifier`, 5xx, 429, delayed responses.
- **Verification** of registration and refresh JWTs with `github.com/golang-jwt/jwt/v5` (already a direct dependency of CVErt Ops) restricted to ES256 and RS256, and JWK parsing with the standard library, as the design spike proposes for production.
- **Logging:** every request and response header that matters (DBSC headers, `Cookie`, `Set-Cookie`, `Origin`, `Sec-Fetch-*`) and every decoded JWT header and payload, to a log file per run. The findings cite these logs.
- **Driving Chrome:** Playwright MCP first (question 1). If Chrome does not perform DBSC under automation, start `chrome.exe --user-data-dir=<scratch dir> http://localhost:<port>` and drive it by hand or ask Sam to click through; record which.
- **Order:** questions 1, 2, 4, 3, 5, 14 first (the happy path and tooling), then 6 to 10, then 11 to 13.

## Outputs

- `dev/prototypes/dbsc/`: the test site, with a README saying how to run it and that it is not production code.
- `dev/plans/2026-12-13-dbsc-prototype-results.md` (dated the day the prototype runs): the answer to each question, with log excerpts, and the corrections each answer makes to the design spike's DBSC section.
- Updates to the design spike where an answer changes it, and an implementation-log entry.
- A recommendation to Sam: write the DBSC implementation plan, change the design first, or stop.

## Guardrails

- Never open or modify Sam's own Chrome profile; never use Claude in Chrome for this.
- A test session's key is protected by the TPM. Chromium has a feature that deletes a session's key when the session ends (`kUnexportableKeyDeletion`; the 2026-08-24 change cited in the design spike enabled it by default on macOS). Record whether ending sessions or deleting a scratch profile leaves anything behind on Windows.
- Port: pick a free one and record it; bind to localhost only.
- Nothing here needs Docker or touches CVErt Ops's database or `.env`.
