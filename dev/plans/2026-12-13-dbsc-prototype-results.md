# DBSC prototype against Chrome on this host: results

Date: 2026-12-13, runs between 22:24 and 22:42 UTC. Branch `claude/dbsc-prototype`, from `dev` at `a47618bc`. No production code.

This answers the fourteen questions of `dev/plans/2026-12-13-dbsc-prototype-design.md` (what the prototype had to establish, and how) for the DBSC design in `dev/plans/2026-12-13-session-device-binding-design.md` (the design spike: recommends Device Bound Session Credentials, sets out the server's session rules and the decisions for Sam). The spike has been corrected where these results change it; [Corrections to the design spike](#corrections-to-the-design-spike) lists each change. The test site is `dev/prototypes/dbsc/` (its README says how to run it).

## Summary

DBSC works on this host in Chrome 158 and Edge 159, with keys in the AMD firmware TPM, and the spike's design holds in outline: registration stores the key, the first successful DBSC refresh confirms the session and retires the refresh tokens, and confirmed sessions renew only through DBSC. The prototype found six things the design must change or add:

1. **DBSC needs real TLS.** Chrome ignores DBSC headers on any response not received over TLS with a valid certificate, `http://localhost` included. CVErt Ops's development setup (`http://localhost:5173` through Vite) cannot exercise DBSC; development and tests of the feature need HTTPS.
2. **One live DBSC session per browser.** Chrome keeps every registered session, even when several name the same cookie, and refreshes all of them together. An older session's refresh can overwrite a newer sign-in's cookie, so the browser silently continues as the earlier session, which can be another user. Sign-in must end the session named by the cookie it receives, sign-in routes must stay inside the session's scope, and registration must find its session from the challenge or the `authorization` value, never from the cookie.
3. **Neither `Clear-Site-Data` nor a new sign-in ends a DBSC session in Chrome 158.** Only the server can, by answering a refresh with `continue: false`. Logout must end the session on the server before it responds.
4. **Timing rules.** Chrome refreshes proactively once the bound cookie has 120 seconds or less to live, and allows 6 signatures per site per 9 minutes, registrations included. The bound cookie must live well over 2 minutes; 10 minutes (the spike's recommendation) fits.
5. **Status codes decide the session's fate.** 403 asks for a signed proof; 5xx, 429 and network errors are temporary; any other 3xx or 4xx, malformed instructions and `continue: false` delete the session; an empty 200 counts as success. A slow refresh endpoint holds page loads for up to 20 seconds.
6. **Challenges must be one-time, and sent in advance.** Chrome resends its cached signed proof for the last challenge it saw; a server that accepted it would accept a replay. Sending the next challenge with each successful refresh makes the following refresh one round trip.

Recommendation: write the DBSC implementation plan, with the corrected design. Nothing found makes DBSC unworkable; every problem found has a server-side answer that the prototype exercised.

## How it was run

- **Site.** A Go test site (`dev/prototypes/dbsc/`, its own module) on `https://localhost:8743` with a self-signed certificate. Sign-in sets `access_token` (`Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`) and a refresh cookie on `/auth`; `/api/me` offers registration; `/dbsc/register` and `/dbsc/refresh` implement the protocol; switches make the server fail on purpose. Every request and response was logged as JSON lines (`dev/prototypes/dbsc/runs/`, kept out of git), and the page posted what it saw to the log.
- **Browsers.** Chrome 158.0.8127.109 and Edge 159.0.4402.55 with scratch profiles (`--user-data-dir` under the session's scratch directory; Sam's profile was never used), started with `--ignore-certificate-errors-spki-list=<the certificate's SPKI hash>`, which makes Chrome treat the certificate as fully valid (`IgnoreErrorsCertVerifier::Verify` resets the verify result) without touching the system trust store. Seven Chrome profiles and one Edge profile were used, partly to reset the signing quota. Tests 1 to 4 ran in visible windows, later ones headless (`--headless`) at Sam's request, after a parity check (Q1).
- **Observation.** Besides the server log, Chrome's own view came from the DevTools protocol (`Network.enableDeviceBoundSessions`, events `Network.deviceBoundSessionsAdded` and `Network.deviceBoundSessionEventOccurred`), recorded by a small CDP recorder. These events give Chrome's reason for every failed registration or refresh and every session deletion.
- **Chromium source** for the reasons behind what was observed: `net/device_bound_sessions/` and `net/url_request/url_request_http_job.cc` at tag `158.0.8127.109`, and `net/base/features.cc` at the same tag for feature defaults.

## Answers

### Q1. Does Chrome 158 perform DBSC for an arbitrary site, and under automation?

Yes for any site, no enrolment: `kDeviceBoundSessions` is enabled by default on Windows and macOS in 158 (`net/base/features.cc`). The first attempt failed for a reason that is not automation: over `http://localhost` Chrome ignored the registration header completely (no request, and no DevTools event). `URLRequestHttpJob::ProcessDeviceBoundSessionsHeader` returns at once unless the response came over TLS with a valid certificate (`!ssl_info.is_valid() || IsCertStatusError(...)`). The endpoint checks accept localhost (`IsSecure` in `session_binding_utils.cc`), but the header is never read. Over HTTPS with an accepted certificate, registration worked at once, in a visible window started with a DevTools port, in headless Chrome, and in Edge.

Playwright MCP's Chrome was not tested over HTTPS: Playwright starts Chrome with its own flags (`--disable-field-trial-config` among them, which does not affect DBSC because it is enabled in code) and the MCP server offers no way to add the certificate flag. Remote debugging does not stop DBSC: every successful run had a DevTools port open.

Headless parity: an ES256 registration took 178 ms headless against 127 to 165 ms in a window, and an RS256 registration 2.14 s against 1.64 s, with the same proof format and the same session behaviour.

### Q2. Exact syntax Chrome accepts

- **Registration header** (response): `Secure-Session-Registration: (ES256 RS256);path="/dbsc/register";challenge="<c>";authorization="<a>"`. A structured-header list; the algorithms are tokens in an inner list and the parameters sit on the inner list. `path` is required and must resolve to a same-site secure URL. Accepted on a `fetch` response and on a 302 (Q3).
- **Registration request**: `POST` to the path, empty body, `Content-Length: 0`, no `Content-Type`, header `Secure-Session-Response: <JWT>`.
- **Registration JWT**: header `{"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":…,"y":…},"typ":"dbsc+jwt"}` (RS256: `{"e":"AQAB","kty":"RSA","n":…}`, 2048-bit); payload `{"authorization":"<a>","jti":"<c>"}`. **No `aud` claim**: Chrome adds it only when `DeviceBoundSessionsIncludeAudienceClaim` is on, which 158 has off by default. ECDSA signatures are raw `r||s` (Chrome converts from DER), so golang-jwt verifies them unchanged.
- **Session instructions** (registration response, JSON): `session_identifier` (required, non-empty), `refresh_url`, `scope` (required, with `include_site` required; `origin`; `scope_specification` entries with `type` `include` or `exclude`, `domain`, `path` as a path prefix), `credentials` (at least one `{"type":"cookie","name":…,"attributes":…}`; attributes limited to `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`). Chrome adds an exclusion for the refresh URL itself. What Chrome stored for the prototype, from DevTools: an origin-scoped rule set with the prototype's exclusions, the cookie craving `{"name":"access_token","domain":"localhost","path":"/","secure":true,"httpOnly":true,"sameSite":"Lax"}`, and a session expiry 400 days after registration.
- **Refresh request**: `POST` to `refresh_url`, empty body, `Sec-Secure-Session-Id: <session_identifier>`, and `Secure-Session-Response: <JWT>` when Chrome holds a challenge for the session.
- **Challenge**: `Secure-Session-Challenge: "<c>";id="<session_identifier>"`, on a 403 or on any other response.
- **Refresh JWT**: header `{"alg":"ES256","typ":"dbsc+jwt"}` (no `jwk`); payload `{"jti":"<c>"}`.
- **Refresh response**: 200 with `Set-Cookie`; a body is optional (empty means no configuration change; JSON must be complete instructions again).

### Q3. Registration offered on `/auth/me`-style responses

Both work. On a `fetch` response (`GET /api/me`, the SPA's pattern) the registration request followed 127 ms later. On a 302 from a sign-in navigation (the OIDC callback's pattern) the registration request followed 134 ms later; the navigation had `Sec-Fetch-Site: none` and the registration request `same-origin`.

Registration can be lost silently, in two ways: a temporary failure (a 500 from the registration endpoint) is not retried, and a registration beyond the signing quota (Q5) is never sent. The server cannot tell either from a browser without DBSC, so it must offer registration again on later `/auth/me` responses while the session is unregistered.

### Q4. Algorithm

Offering `(ES256 RS256)` gave ES256; `(RS256)` gave RS256; `(RS256 ES256)` gave RS256. Chrome takes the first algorithm in the server's list that its key provider supports, so the server must list ES256 first. This AMD firmware TPM supports both. Key generation time shows the key is made in the TPM: ES256 registration 122 to 178 ms, RS256 1.6 to 2.1 s, in Chrome and Edge alike. ES256 alone was not offered separately; the ES256-first runs cover it.

### Q5. Confirmation at the first refresh, and refresh timing

The first refresh after registration was `403` with a challenge, then a signed proof, then `200`; the server confirmed the session there (marked it, retired its refresh tokens, cleared the refresh cookie with `Max-Age=0` on `/auth`), as the spike designs. Without the access cookie, a held navigation waited about 30 ms for the two round trips.

Two timing rules, from `session_service_impl.cc` and observed:

- **Proactive refresh.** When an in-scope request is made and the bound cookie has 120 seconds or less to live (`kProactiveRefreshThreshold`), Chrome refreshes in the background without holding the request. With a 60-second cookie, every request started a refresh. After a failed proactive refresh Chrome stops trying proactively until a refresh succeeds; the cookie's expiry then forces a held refresh.
- **Signing quota.** 6 signatures per site per 9 minutes (`kSigningQuota`, `kSigningQuotaInterval`), registrations included. Observed: in one profile, a registration and a refresh signature at 22:26 and 22:27 and four registrations from 22:29:12 to 22:29:40 went through; a seventh signature, a registration at 22:29:41, was never sent, and nothing told the page. When the quota is exhausted a refresh fails as temporary.

Together they set the bound cookie's lifetime: each refresh needs one signature, a refresh happens about 2 minutes before expiry, and a busy user also signs in or registers now and then. A cookie under about 4 minutes would exhaust the quota for an active user; the spike's 10 minutes means one signature about every 8 minutes.

**Challenge sent in advance.** With `Secure-Session-Challenge` on each successful refresh response, the next refresh sent a proof for that challenge at once and took one round trip (`200`). Without it every refresh is `403` then `200`.

**Replayed proofs.** Chrome caches the signed proof for the last challenge it holds and sends it again on the next refresh when no new challenge has arrived (`AttemptChallengeSigning` reuses `GetLatestSignedRefreshChallenge`); this saves a signature. The prototype's first server cleared the challenge after a success and then skipped the `jti` check, and accepted Chrome's resent proof four times. The server must treat each challenge as single-use and answer a proof for a used or unknown challenge with `403` and a new challenge; sending the next challenge in advance makes this case rare.

### Q6. Rejected registration instructions

| Registration response | DevTools result | Session |
|---|---|---|
| Malformed JSON | `InvalidConfigJson` | none |
| No `session_identifier` | `InvalidSessionId` | none |
| No `scope` | `MissingScope` | none |
| 500 | `TransientHttpError` | none, and no retry |

Cookies set on a rejected registration response are kept (ordinary `Set-Cookie` processing): after the malformed response, the next request carried the access cookie that response set. In each case the server had already stored the key and believed the session registered, while Chrome had none. This is the case the spike's confirmation step exists for: nothing is retired until a DBSC refresh succeeds.

### Q7. Termination

- `{"session_identifier":"<id>","continue":false}` on a refresh: session deleted, DevTools `ServerRequestedTermination` and deletion reason `ServerRequested`. The held request continued without the cookie.
- `{"continue":false}` without `session_identifier`: session deleted too, as a fatal error (`InvalidSessionId`, deletion reason `InvalidSessionParams`). Including the identifier is correct, not required.
- `Clear-Site-Data: "cookies"` on a refresh response (200, no body): ignored. Cookies stayed and the session continued; Chrome's DBSC requests do not pass through the loader that handles that header.
- `Clear-Site-Data: "cookies"` on an ordinary response (`POST /api/csd`): the cookies were cleared, but the session stayed. The next navigation was held for a refresh, which succeeded and set a new cookie.

From `SessionError::GetDeletionReason`: a refresh deletes the session on `continue: false`, any 3xx or 4xx other than 403 (so 401 or 404 too), five challenge round trips without success, a signing error, and any invalid instructions; it keeps the session on network errors, 429, 5xx, signing-quota exhaustion and temporary signing errors.

### Q8. Temporary failures

| Refresh response | Result | Held request | Session |
|---|---|---|---|
| 500 | `TransientHttpError` | released at once without the cookie (the page got 401) | kept; the next refresh after the server recovered succeeded |
| 429 with `Retry-After: 30` | `TransientHttpError` | as for 500 | kept |
| No answer for 35 s | `NetError` (`net::ERR_TIMED_OUT`) after exactly 20.0 s | held 20 s, then released without the cookie | kept |

The 20 seconds is Chrome's timeout for a refresh that holds a request (`kInteractiveFetchTimeout`; 30 s for a background one). A slow refresh endpoint therefore freezes page loads; the server should give DBSC refresh a short deadline of its own and answer 5xx rather than hang.

An empty `200` counts as a successful refresh even when it sets no cookie, so the server must never answer a refused refresh that way.

### Q9. Logout and re-sign-in

- **Logout with the bound cookie expired.** Chrome held `POST /auth/logout`, refreshed (which also confirmed the session), then sent the logout with the new cookie, so the server identified the session. The logout response cleared the access cookie, Chrome refreshed again at once, the server (which had already ended the session) answered `continue: false`, and Chrome deleted the session. Logout must end the session on the server before it responds.
- **A new sign-in while a session is registered.** Chrome kept every session: one profile held four registered sessions at once, all naming `access_token`. When that cookie entered the proactive window, one request made all four refresh in the same millisecond. Each live session's refresh sets `access_token` to its own session's token, so the last response decides which session the browser is in.
- **The overwrite, observed.** A new tab's navigation started a proactive refresh of the earlier session; 13 ms later the new sign-in set its cookie; 9 ms after that the earlier session's refresh response set the earlier session's cookie over it, and the new tab's `/api/me` identified the earlier session. The same race made a registration fail: the registration request carried the earlier session's cookie, the prototype looked the session up by cookie, found the wrong one and answered 400 (which Chrome treats as permanent), although the proof's `authorization` claim named the right session.
- **The fix, validated.** With sign-in ending the session named by the access cookie it receives, the same race ended with the earlier session's refresh answered `continue: false` and deleted (`ServerRequested`) and no overwrite; with registration finding its session from the `authorization` claim, the new session registered. The earlier session's refresh request carried the new session's cookie, which gives the refresh endpoint a second rule (below).
- **Delayed confirmation after a newer sign-in.** With refresh answers delayed 4 s, a session's confirmation refresh was sent, a new sign-in followed 1.4 s later and ended that session, and the delayed refresh, processed after the sign-in, was answered `continue: false`. The confirmation must re-check the session's state under the session-row lock after any slow work, as the spike's consistency rule says.

The fix depends on the sign-in request carrying the earlier session's cookie. Chrome holds in-scope requests to refresh first, so sign-in routes must be inside the session's scope (the prototype excluded `/auth/signin` and still got the cookie only because it had not yet expired). If the earlier session's refresh fails at that moment, the sign-in arrives without its cookie; the second rule covers the later case where that earlier session refreshes while the new session's cookie is present.

### Q10. Origin headers and cookies on Chrome's DBSC requests

Every registration and refresh request carried `Origin: https://localhost:8743`, `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Dest: empty` (set by `SetupCommonFetchMetadata` in `registration_fetcher.cc`), the site's cookies whose path matches the endpoint (the access cookie whenever it had not expired), and no `X-Requested-By`. The spike's project-policy check (refuse another site's `Origin` or `Sec-Fetch-Site`) passes. `csrfProtect` would refuse every one of these requests that carries the access cookie, so both endpoints must be exempt from it, as the spike says. A refresh cookie scoped to `/api/v1/auth` reaches DBSC endpoints only if they are placed under that path.

### Q11. `aik_required`

Ignored. With `aik_required=?1` in the registration header, Chrome 158 sent an ordinary `dbsc+jwt` proof with no attestation. The parameter is read only when `DeviceBoundSessionsForSingleSignOn` is on, which is off by default. A server receives no evidence that the key is in hardware; the spike's statement stands.

### Q12. Edge 159

Same as Chrome 158: ES256 registration in 122 ms, RS256 in 1.68 s, the same proof format (`dbsc+jwt`; `jti` and `authorization`; no `aud`), confirmation at the first refresh, and the re-sign-in fix terminating the earlier session.

### Q13. Profile copy on the same host

A profile copied (with Chrome stopped) to a new directory and started headless held the session and refreshed it twice, signing with the copied key: the same TPM loads the wrapped key. This host cannot show the case that matters, a copy on another machine. From source, a key that fails to unwrap deletes the session (`DeletionReason::kFailedToUnwrapKey`, `session_service_impl.cc`), which is what binds the session to the device.

What Chrome stores: a SQLite database at `<profile>\Default\Network\Device Bound Sessions`, table `dbsc_session_tbl` (`key` TEXT, the site; `proto` BLOB, about 770 bytes per session holding the identifier, refresh URL, scope rules, cookie cravings and the wrapped key). The user's Microsoft Platform Crypto Provider lists no persisted keys, so Chrome keeps nothing in the TPM's key store; deleting a profile leaves nothing behind.

### Q14. Inspection

Chrome 158 has no DBSC page among its `chrome://` URLs (only `net-export` and `net-internals` are network-related). The DevTools protocol exposes everything needed: `Network.enableDeviceBoundSessions` lists each site's sessions with their scope rules, cookie cravings and expiry, and reports every registration, challenge, refresh and termination with its result and, on failure, the reason and the failing request. The DevTools Application panel is built on the same protocol; it was not inspected.

## Corrections to the design spike

Made in `dev/plans/2026-12-13-session-device-binding-design.md`, DBSC section:

1. Registration and refresh need HTTPS with a valid certificate; localhost over HTTP does not work. Development and testing need TLS.
2. Ending a session: `Clear-Site-Data` does not end a DBSC session in Chrome 158; termination instructions do, with or without `session_identifier` (with it, the end is recorded as server-requested).
3. Registration endpoint: find the session from the challenge or `authorization` value issued to it, not from the access cookie.
4. Registration offer: offer again on later `/auth/me` responses while unregistered, since a lost registration is invisible to the server.
5. Refresh endpoint: single-use challenges, with a used or unknown one answered by 403 and a new challenge; the next challenge sent in advance; a short deadline; no empty 200 for a refusal; a refresh carrying a live access cookie of a newer session of the same browser ends the refreshing session.
6. A new sign-in: Chrome neither replaces nor clears earlier sessions; sign-in routes stay in the session's scope so the sign-in carries the earlier session's cookie.
7. Timing: proactive refresh at 120 seconds and the 6-per-9-minutes signing quota, which bound the bound cookie's lifetime from below.
8. The `Clear-Site-Data` decision for logout is dropped: the header would not end the session.
9. Coverage: observed on this host (Chrome 158, Edge 159, AMD firmware TPM with ES256 and RS256).
10. Recommendation: the prototype is done; next is the implementation plan.

## What was not tested

- Playwright MCP's own Chrome over HTTPS (the MCP server cannot add the certificate flag); DBSC under remote debugging was tested instead.
- A copy of a profile on another machine (needs a second machine with a TPM).
- macOS, and Chrome's software-key testing mode.
- The DevTools Application panel's DBSC view.
- A refresh response delayed in the network after the server processed it (the delay test held the request before processing). With sign-in ending the earlier session, such a response sets a cookie for an ended session, which the server then refuses; the user signs in again.
