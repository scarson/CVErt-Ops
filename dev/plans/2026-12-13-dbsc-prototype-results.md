# DBSC prototype against Chrome on this host: results

Date: 2026-12-13, runs between 22:24 and 22:42 UTC. Branch `claude/dbsc-prototype`, from `dev` at `a47618bc`. No production code.

This answers the fourteen questions of `dev/plans/2026-12-13-dbsc-prototype-design.md` (what the prototype had to establish, and how) for the DBSC design in `dev/plans/2026-12-13-session-device-binding-design.md` (the design spike: recommends Device Bound Session Credentials, sets out the server's session rules and the decisions for Sam). The spike has been corrected where these results change it; [Corrections to the design spike](#corrections-to-the-design-spike) lists each change. The test site is `dev/prototypes/dbsc/` (its README says how to run it).

## Summary

DBSC works on this host in Chrome 158 and Edge 159, and the spike's design holds in outline: registration stores the key, the first successful DBSC refresh confirms the session and retires the refresh tokens, and confirmed sessions renew only through DBSC. The prototype found six things the design must change or add:

1. **DBSC needs real TLS.** Chrome ignores DBSC headers on any response not received over TLS with a valid certificate, `http://localhost` included. CVErt Ops's development setup (`http://localhost:5173` through Vite) cannot exercise DBSC; development and tests of the feature need HTTPS.
2. **Several DBSC sessions in one browser overwrite each other's cookie.** Chrome keeps every registered session that has its own `session_identifier`, even when several name the same cookie (a registration with an existing identifier replaces that session), and refreshes them together; an older session's refresh overwrote a newer sign-in's cookie, so the browser continued as the earlier session, which could be another user. Sign-in must end the session named by the cookie it receives (validated), sign-in routes must stay inside the session's scope, and registration must find its session from the challenge or the `authorization` value rather than the cookie. A further refresh-side rule is proposed but not tested.
3. **The server ends a browser's DBSC session through a refresh response.** Termination instructions end it, as does any response Chrome treats as fatal; `Clear-Site-Data: "cookies"` clears the cookies but leaves the session, and a new sign-in with a new identifier does not replace it. Ending the session in the server's own records is a separate step: logout must do that before it responds, so that the next refresh is told to stop.
4. **Timing rules.** Chrome refreshes proactively once the bound cookie has 120 seconds or less to live, and allows 6 signatures per site per 9 minutes, registrations included. The bound cookie must live well over 2 minutes; 10 minutes (the spike's recommendation) fits.
5. **Status codes decide the session's fate.** For the final response (redirects are followed first): 403 with a challenge asks for a signed proof; 5xx, 429, 407 and network errors are temporary; other 3xx and 4xx responses, malformed instructions and `continue: false` delete the session; an empty 200 counts as success. A refresh that holds a page load can take 20 seconds per request before timing out.
6. **Challenges must be single-use, and sent in advance.** Chrome resends its cached signed proof for the last challenge it saw; a server that accepted it would accept a replay. Sending the next challenge with each successful refresh lets the following refresh take one round trip.

Recommendation: write the DBSC implementation plan, with the corrected design. Nothing found makes DBSC unworkable; each problem found has a server-side answer, most of them exercised here. What was not exercised is listed at the end and belongs in the plan's tests.

## How it was run

- **Site.** A Go test site (`dev/prototypes/dbsc/`, its own module) on `https://localhost:8743` with a self-signed certificate. Sign-in sets `access_token` (`Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`) and a refresh cookie on `/auth`; `/api/me` offers registration; `/dbsc/register` and `/dbsc/refresh` implement the protocol; switches make the server fail on purpose.
- **Logs.** Each request is one JSON line in `dev/prototypes/dbsc/runs/` (kept out of git; timestamps there are local time, UTC−6, while this document uses UTC). A line is written when the handler returns, with the request headers and the response headers the handler set; requests for `/` (the test page) and the favicon are not logged, so a held navigation's own request is visible only through the page's report and DevTools. The page posts what it saw to `/client-log`, which is logged.
- **Server versions and logs.** Four server builds ran, each with its own log:

  | Log | Server | Runs |
  |---|---|---|
  | `20261213T222406Z.jsonl` | first build, plain HTTP | Q1 over HTTP (Playwright's Chrome) |
  | `20261213T222609Z.jsonl` | HTTPS; the refresh handler skipped the `jti` check once a challenge had been used | profile 1: first registration and refreshes (Q1, Q5) |
  | `20261213T222802Z.jsonl` | as committed, except the two Q9 fixes below | profiles 1 to 6 (Q3 to Q11, Q14) |
  | `20261213T223922Z.jsonl` | as committed: sign-in ends the session named by its cookie (`signin_ends_prior`), registration finds its session from `authorization` (`reg_lookup`), `POST /api/csd` | profile 7 and its copy (Q7, Q9, Q13), Edge (Q12) |

- **Browsers.** Chrome 158.0.8127.109 and Edge 159.0.4402.55 with scratch profiles (`--user-data-dir` in the session's scratch directory; Sam's profile was never used). Each was started with `--ignore-certificate-errors-spki-list=<base64 SHA-256 of the certificate's SubjectPublicKeyInfo>`, which makes the browser treat that certificate as fully valid (`IgnoreErrorsCertVerifier::Verify` resets the verify result) without touching the system trust store. Profiles 1 to 4 ran in visible windows; profiles 5 to 7, the copy and Edge ran headless (`--headless`) at Sam's request, after the parity check in Q1. Fresh profiles also reset the signing quota (Q5).
- **Observation.** Besides the server log, the browser's own view came from the Chrome DevTools Protocol (CDP): the command `Network.enableDeviceBoundSessions` and the events `Network.deviceBoundSessionsAdded` and `Network.deviceBoundSessionEventOccurred`, recorded per profile in `runs/cdp-p1.jsonl` to `cdp-p7.jsonl`, `cdp-p7copy.jsonl` and `cdp-edge.jsonl` by a small CDP recorder. Recording for profile 1 started at 22:30:51, after its first tests. The events give the browser's result for registrations, challenges, refreshes and deletions, with a reason on failure.
- **Chromium source.** From tag `158.0.8127.109`: `net/base/features.cc` (feature defaults), `net/url_request/url_request_http_job.cc`, and from `net/device_bound_sessions/`: `session.cc`, `session_service.cc`, `session_service_impl.cc`, `session_error.cc`, plus `services/network/ignore_errors_cert_verifier.cc`. From Chromium `main` (read 2026-12-13; the same directory): `registration_fetcher.cc`, `registration_fetcher_param.cc`, `session_challenge_param.cc`, `session_binding_utils.cc`, `session_json_utils.cc`, `session_inclusion_rules.cc`, `cookie_craving.cc`. `main` differs from 158 in places (for example the signing-quota code). Each source reference below names its version, and a behaviour taken from `main` that the runs did not observe is marked as not exercised.

## Answers

### Q1. Does Chrome 158 perform DBSC for an arbitrary site, and under automation?

Yes, with no enrolment: `kDeviceBoundSessions` is enabled by default on Windows and macOS in 158 (`features.cc`), and the test site registered without any. Chrome does pass a list of restricted sites to DBSC, which may not register while `DeviceBoundSessionsForRestrictedSites` is off (its default); the list's contents were not examined, and a self-hosted CVErt Ops is unlikely to be on it. The first attempt failed for a reason that is not automation: over `http://localhost` Chrome ignored the registration header, sending no registration request; a CDP check in that browser listed no sessions and reported no registration event (seen live, not saved). In 158, `URLRequestHttpJob::ProcessDeviceBoundSessionsHeader` returns at once unless the response came over TLS with a valid certificate (`!ssl_info.is_valid() || IsCertStatusError(...)`); the registration endpoint's own check accepts localhost (`IsSecure`), but the header is never read. Over HTTPS with an accepted certificate, registration worked at once: in a visible window started with a DevTools port, in headless Chrome, and in Edge.

Playwright MCP's Chrome was not tested over HTTPS: the MCP server as configured in this session exposed no way to add the certificate flag. Remote debugging does not stop DBSC: every successful run had a DevTools port open.

Headless parity: headless Chrome registered with ES256 in 124 to 178 ms (visible windows: 127 to 179 ms; times run from the response that offered registration to the registration request's arrival, whatever the server then answered), refreshed, confirmed and terminated sessions the same way with ES256, and produced the same proof format. Its one RS256 registration request arrived 2.14 s after the offer (visible windows: 1.64 and 2.24 s); the server refused that request for an unrelated reason (Q9), so the timing shows the browser's work but there is no successful headless Chrome RS256 registration.

### Q2. Exact syntax Chrome accepts

- **Registration header** (response): `Secure-Session-Registration: (ES256 RS256);path="/dbsc/register";challenge="<c>";authorization="<a>"`. A structured-header list: the algorithms are tokens in an inner list and the parameters sit on the inner list. `path` is required and must resolve to a same-site secure URL. Accepted on a `fetch` response and on a 302 (Q3).
- **Registration request**: `POST` to the path, empty body, `Content-Length: 0`, no `Content-Type`, header `Secure-Session-Response: <JWT>`.
- **Registration JWT**: header `{"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":…,"y":…},"typ":"dbsc+jwt"}` (RS256: `{"e":"AQAB","kty":"RSA","n":…}`, 2048-bit); payload `{"authorization":"<a>","jti":"<c>"}`. **No `aud` claim**: the browser adds it only when the feature `DeviceBoundSessionsIncludeAudienceClaim` is on, and 158 has it off. ECDSA signatures are raw `r||s`, so golang-jwt verifies them unchanged.
- **Session instructions** (registration response, JSON): `session_identifier` (required, non-empty), `refresh_url`, `scope` (required, with `include_site` required; `origin`; `scope_specification` entries with `type` `include` or `exclude`, `domain`, and `path` as a path prefix), and `credentials` (at least one `{"type":"cookie","name":…,"attributes":…}`; attributes limited to `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`). Chrome turns each credential into a *cookie craving*, its record of the cookie the session must keep present, and adds an exclusion for the refresh URL itself. What it stored for the prototype, from CDP: an origin-scoped rule set with the prototype's exclusions, the craving `{"name":"access_token","domain":"localhost","path":"/","secure":true,"httpOnly":true,"sameSite":"Lax"}`, and a session expiry 400 days after registration.
- **Refresh request**: `POST` to `refresh_url`, empty body, `Sec-Secure-Session-Id: <session_identifier>`, and `Secure-Session-Response: <JWT>` when the browser holds a challenge for the session.
- **Challenge**: `Secure-Session-Challenge: "<c>";id="<session_identifier>"`, on a 403 or on any other response.
- **Refresh JWT**: header `{"alg":"ES256","typ":"dbsc+jwt"}` (no `jwk`); payload `{"jti":"<c>"}`.
- **Refresh response**: 200 with `Set-Cookie`; a body is optional (empty means no configuration change; JSON must be complete instructions again).

### Q3. Registration offered on `/auth/me`-style responses

Both work. On a `fetch` response (`GET /api/me`, the SPA's pattern) the registration request followed 127 ms later. On a 302 from a sign-in navigation (the pattern of the OAuth callbacks) it followed 134 ms later; the navigation had `Sec-Fetch-Site: none` and the registration request `same-origin`.

Registration can be lost without the server learning why. A registration endpoint answering 500 was not retried (one request, CDP `TransientHttpError`). In profile 1, a registration offer that would have needed the seventh signature within 9 minutes (Q5) produced no registration request at all; the signing quota explains it, but CDP was not yet recording in that profile, so the cause is inferred. Either way, the server must offer registration again on later `/auth/me` responses while the session is unregistered.

### Q4. Algorithm

Offering `(ES256 RS256)` gave ES256; `(RS256)` gave RS256; `(RS256 ES256)` gave RS256. The browser takes the first algorithm in the server's list that its key provider supports, so the server must list ES256 first. ES256 alone was not offered; the ES256-first runs cover it.

Time from the offer to the registration request: ES256 122 to 179 ms in every browser; RS256 1.64 and 2.24 s in Chrome windows, 2.14 s headless (a registration the server then refused), 1.67 s in Edge. The interval covers key generation, signing and the request. The RSA times fit generating a 2048-bit key in a TPM and are consistent with Chrome's Windows key provider, the TPM through the Microsoft Platform Crypto Provider; no software-key timing was taken for comparison, and the protocol gives the server no evidence of where the key is (Q11).

### Q5. Confirmation at the first refresh, and refresh timing

The first refresh after registration was `403` with a challenge, then a signed proof, then `200`; the server confirmed the session there (marked it, retired its refresh tokens, cleared the refresh cookie with `Max-Age=0` on `/auth`), as the spike designs. In the recovery run of Q8, a navigation held for that exchange loaded about 30 ms after the refresh began.

Two timing rules, from `session_service_impl.cc` (158) and observed:

- **Proactive refresh.** When an in-scope request is made and the bound cookie has 120 seconds or less to live (`kProactiveRefreshThreshold`), the session becomes eligible for a background refresh that does not hold the request. Chrome skips it while the session is backing off after temporary errors, after a failed proactive attempt until a refresh succeeds, while another refresh of the session runs, or while its key is unavailable; a missing or expired cookie instead holds the request for a refresh. With a 60-second cookie, every request in profile 1 started a refresh (`20261213T222609Z.jsonl`, 22:27:05 to 22:27:45).
- **Signing quota.** 6 signatures per site per 9 minutes (`kSigningQuota`, `kSigningQuotaInterval`), registrations included. In profile 1, a registration and a refresh signature at 22:26 and 22:27 and four registrations from 22:29:12 to 22:29:40 went through, and the next offer, at 22:29:41, produced nothing (Q3). When the quota is exhausted a refresh fails as temporary.

Together they bound the bound cookie's lifetime from below: each refresh needs a signature, and a refresh comes 120 s before expiry. Six signatures per 540 s allow one every 90 s, so steady use alone exhausts the quota below a lifetime of about 210 s; sign-ins, registrations and retries need margin above that. The spike's 10 minutes means about one signature every 8 minutes.

**Challenge sent in advance.** With `Secure-Session-Challenge` on each successful refresh response, the next refresh in profile 6 sent a proof for that challenge at once and took one round trip. This needs the browser to still hold that challenge: in the profile-copy run (Q13) a refresh after such a response still began with a 403. Without an advance challenge every refresh is `403` then `200`.

**Replayed proofs.** The browser caches the signed proof for the last challenge it holds and sends it again on a later refresh when no new challenge has arrived, which saves a signature (`AttemptChallengeSigning`, `registration_fetcher.cc`, `main`; observed). The second server build cleared the challenge after a success and then skipped the `jti` check, and accepted the resent proof four times (`20261213T222609Z.jsonl`). The server must treat each challenge as single-use and answer a proof for a used or unknown challenge with `403` and a new challenge; sending the next challenge in advance makes this case rare.

### Q6. Rejected registration instructions

Profile 3, `20261213T222802Z.jsonl` and `cdp-p3.jsonl`, 22:31:48 to 22:32:16:

| Registration response | CDP result | Session |
|---|---|---|
| Malformed JSON | `InvalidConfigJson` | none |
| No `session_identifier` | `InvalidSessionId` | none |
| No `scope` | `MissingScope` | none |
| 500 (before the proof is checked) | `TransientHttpError` | none, and no retry |

Cookies set on a rejected registration response are kept (ordinary `Set-Cookie` processing): after the malformed response, the next request carried the access cookie that response set. In the first three cases the server had already stored the key and believed the session registered, while the browser had none; this is the case the spike's confirmation step exists for, since nothing is retired until a DBSC refresh succeeds. In the 500 case the server stored nothing and knows the attempt failed.

### Q7. Termination and the end of a session

- `{"session_identifier":"<id>","continue":false}` on a refresh: session deleted, CDP `ServerRequestedTermination` and deletion reason `ServerRequested` (profiles 4 and 7, both proactive refreshes). In profile 1, after a server restart, a held refresh answered this way let the held request go on without the cookie (`20261213T222802Z.jsonl`, 22:28:46, before CDP recording began there).
- `{"continue":false}` without `session_identifier` (profile 6): session deleted too, as invalid instructions (`InvalidSessionId`, deletion reason `InvalidSessionParams`). Including the identifier is correct, not required.
- `Clear-Site-Data: "cookies"` on a refresh response (200, no body, no `Set-Cookie`; profile 6): existing cookies stayed and the session continued. Whether the header affects cookies set by the same refresh response was not tested.
- `Clear-Site-Data: "cookies"` on an ordinary response (`POST /api/csd`, profile 7): the cookies were cleared, but the session stayed. The next navigation was held for a refresh, which succeeded and set a new cookie.

What else ends a session. In 158, `SessionError::GetDeletionReason` and `Session::InformOfRefreshResult` make these error types fatal: persistent HTTP error, invalid challenge, too many challenges, signing error and every invalid-instructions error; and these temporary: network error, proxy error, transient HTTP error, signing-quota exhaustion and transient signing error. The mapping from HTTP status to error type was read only in `main` (`registration_fetcher.cc`): redirects are followed first; on the final response 407 is a proxy error; 429 and 5xx are transient; other 3xx and 4xx responses are persistent (so 401 and 404 end the session); a 403 makes the browser sign the challenge it holds (normally the one on that response), and is an invalid challenge when it holds none; five round trips without success is too many challenges. The observations agree where they reach (500, 429, 400, 403 with a challenge); the 407 case and the five-round-trip limit were not exercised. The session's own expiry ends it, and so does a persistent failure to restore its key (`kFailedToUnwrapKey`; a transient one only fails that refresh). A registration under an existing `session_identifier` replaces that session (deletion reason `kReplaced`, `session_service_impl.cc`, 158); the prototype always used new identifiers.

### Q8. Temporary failures

All in profile 2 (`20261213T222802Z.jsonl` and `cdp-p2.jsonl`, 22:31:19 to 22:33:08), with a 30-second bound cookie, triggering a refresh by opening the test page after the cookie expired. (A first page load at 22:31:10, 3 s before expiry, met the 500 in a proactive refresh, which did not hold the page.)

| Refresh response | CDP result | Held navigation | Session |
|---|---|---|---|
| 500 | `TransientHttpError` | went ahead about 15 ms after the failed refresh, without the expired cookie | kept; the first refresh after the server recovered succeeded |
| 429 with `Retry-After: 30` | `TransientHttpError` | as for 500 | kept |
| no answer for 35 s | `NetError` (`net::ERR_TIMED_OUT`) after 20.0 s | held 20 s, then went ahead without the cookie | kept |

The 20 seconds is the timeout of one refresh request that holds the user's request (`kInteractiveFetchTimeout`; 30 s for a background one; `registration_fetcher.cc`, `main`). A refresh can take several requests (a 403 round trip, then the signed request), and a held request can also join a background refresh already running (`session_service_impl.cc`, 158), whose requests have a 30 s limit in `main` (not exercised), so a slow refresh endpoint can hold a page load for longer than 20 s. The endpoint needs a short deadline of its own and should answer 5xx rather than hang.

An empty `200` counts as a successful refresh even when it sets no cookie (profile 6, where the server's `Clear-Site-Data` switch answered that way), so the server must never answer a refused refresh with it.

### Q9. Logout and re-sign-in

- **Logout with the bound cookie expired** (profile 4; `20261213T222802Z.jsonl`, 22:34:24.446 to 22:34:24.466). The browser held `POST /auth/logout`, refreshed (which also confirmed the session), then sent the logout with the new cookie, so the server identified and ended the session. A further refresh followed at once, a proactive one (the 30-second cookie was inside the 120-second window), and the server, having ended the session, answered `continue: false`; the browser deleted it (`ServerRequested`). This shows that logout must end the session on the server before it responds; it does not show what the browser does after a logout response clears a long-lived cookie, which ordinary scope rules suggest is a held refresh at the next in-scope request.
- **Several sessions in one profile.** The browser kept every registered session, each with its own identifier: profile 1 held four at once, all naming `access_token`. When that cookie entered the proactive window, one request made all four refresh in the same millisecond (`20261213T222802Z.jsonl` and `cdp-p1.jsonl`, 22:38:39.428). The server had been reset, so all four were terminated; this run shows the concurrent refreshes, and the next one shows the overwrite.
- **The overwrite** (profile 5; `20261213T222802Z.jsonl`, 22:35:42.023 to 22:35:42.073, and the failed registration 22:36:14.798 to 22:36:16.961). A new tab's navigation started a proactive refresh of the earlier session; 13 ms later the new sign-in set its cookie; 9 ms after that the earlier session's refresh response set the earlier session's cookie over it, and the new tab's `/api/me` identified the earlier session. The same race made a registration fail: the registration request carried the earlier session's cookie, the server (looking the session up by cookie) found the wrong one and answered 400, which the browser treats as permanent (`PersistentHttpError`), although the proof's `authorization` claim named the right session.
- **Sign-in ending the earlier session, validated** (profile 7, fourth build; `20261213T223922Z.jsonl`, 22:39:41.968 to 22:39:42.160). The same race recurred with an earlier session that was registered but not yet confirmed: its first refresh received its 403 and challenge, the new sign-in arrived and ended that session, and the earlier session's signed confirmation attempt 10 ms later was answered `continue: false` before its proof was checked, and the browser deleted the session; nothing overwrote the new cookie, and the new session registered. Its registration request carried the right cookie, so finding the session from `authorization` was used but not tested against a mismatched cookie.
- **A delayed refresh of an ended session** (profile 7, 22:39:56 to 22:40:00). With refresh answers delayed 4 s, a refresh of a registered but unconfirmed session was sent, a new sign-in 1.4 s later ended that session, and the delayed refresh, processed after the sign-in, was answered `continue: false`. That refresh was the first, unsigned request of the exchange. Neither run delayed a signed confirmation already being verified when the sign-in arrived; the confirmation must check the session's state under the session-row lock, as the spike's consistency rule says.

Two conditions for the sign-in rule:

- The sign-in request must carry the earlier session's cookie. The browser holds an in-scope request to refresh first only if the request is browser-initiated, comes from an initiator inside the session's scope, or from one listed in `allowed_refresh_initiators` (`Session::AllowedToInitiateRefresh`, `session.cc`, 158). So sign-in routes must be inside the session's scope. The SPA's own sign-in requests have the site as initiator. Which initiator an OAuth or OIDC callback has depends on the flow: an uninterrupted redirect chain started by the SPA may keep the site as initiator, while a navigation started from the provider's page (after the user signs in or approves there) may have the provider as initiator, and the browser would then hold the callback only if the provider is listed in `allowed_refresh_initiators`. No provider flow was tested; the implementation plan must test both kinds. The prototype excluded `/auth/signin` and received the cookie only because it had not yet expired.
- If the earlier session's refresh fails at that moment, the sign-in arrives without its cookie. In the race above, the earlier session's refresh request carried the new session's cookie, which suggests a second rule for the refresh endpoint: a refresh carrying a live access cookie of a different, newer session ends the refreshing session. The prototype did not implement or test it.

In the prototype an ended session's access tokens stop working at once; in CVErt Ops `RequireAuthenticated` checks the access token without reading a session row, so an access cookie set for an ended session by a late response would work until it expires (at most the bound lifetime).

### Q10. Origin headers and cookies on the browser's DBSC requests

Every registration and refresh request carried `Origin: https://localhost:8743`, `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Dest: empty` (`SetupCommonFetchMetadata`, `registration_fetcher.cc`, `main`), the site's cookies whose path matches the endpoint (the access cookie whenever it had not expired), and no `X-Requested-By`. The spike's project-policy check (refuse another site's `Origin` or `Sec-Fetch-Site`) passes. `csrfProtect` would refuse every one of these requests that carries the access cookie, so both endpoints must be exempt from it, as the spike says. A refresh cookie scoped to `/api/v1/auth` reaches DBSC endpoints only if they are placed under that path.

### Q11. `aik_required`

Ignored. With `aik_required=?1` in the registration header (profile 3, `20261213T222802Z.jsonl`, 22:32:39), Chrome 158 sent an ordinary `dbsc+jwt` proof without the attestation-key (AIK) statement that `dbsc+aik` would carry. The parameter is read only when the feature `DeviceBoundSessionsForSingleSignOn` is on, which is off by default. A server receives no evidence that the key is in hardware; the spike's statement stands.

### Q12. Edge 159

Same as Chrome 158 (headless; `20261213T223922Z.jsonl` and `cdp-edge.jsonl`, 22:41:48 to 22:41:57): ES256 registration in 122 ms, RS256 in 1.67 s (no refresh with the RS256 key followed), the same proof format (`dbsc+jwt`; `jti` and `authorization`; no `aud`), confirmation at the first refresh, and the sign-in rule terminating the earlier session.

### Q13. Profile copy on the same host

Profile 7, holding a session, was stopped, copied to a new directory, and started headless. The copy held the session and refreshed it twice (`cdp-p7copy.jsonl`, 22:41:17 and 22:41:21), signing with the copied key: the same machine restores the stored key. This host cannot show the case that matters, a copy on another machine. From source, a key that cannot be restored there ends the session if the failure is persistent (`DeletionReason::kFailedToUnwrapKey`, `OnSessionKeyRestored`, `session_service_impl.cc`, 158), which is what binds the session to the device; that depends on the key being bound to this machine's TPM, which the prototype could not observe directly (Q4).

What Chrome stores, inspected in profiles 5 and 6 while the run went on (read with Python's `sqlite3` from a copy of the file; not saved): a SQLite database at `<profile>\Default\Network\Device Bound Sessions`, table `dbsc_session_tbl` (`key` TEXT, the site; `proto` BLOB, 767 bytes for the one session, holding the identifier, refresh URL, scope rules, cookie craving and the stored key). `certutil -user -csp "Microsoft Platform Crypto Provider" -key` listed no keys for the user, so Chrome left no named key in that provider; whether the wrapped key needs this TPM was not verified.

### Q14. Inspection

Chrome 158's `chrome://chrome-urls` (read in profile 3; not saved) lists no DBSC page; the network-related pages are `chrome://net-export` and `chrome://net-internals`. The DevTools protocol exposes what is needed: `Network.enableDeviceBoundSessions` lists each site's sessions with scope rules, cookie cravings and expiry, and `Network.deviceBoundSessionEventOccurred` reports every registration, challenge, refresh and termination with its result; failed HTTP exchanges also name the failing request and status, while invalid instructions give only the result name. The DevTools Application panel, built on the same protocol, was not inspected.

## Corrections to the design spike

Made in `dev/plans/2026-12-13-session-device-binding-design.md`, DBSC section and decisions:

1. Registration and refresh need HTTPS with a valid certificate; localhost over HTTP does not work. Development and testing need TLS.
2. Ending a session: `Clear-Site-Data` does not end a DBSC session in Chrome 158; termination instructions do, with or without `session_identifier`.
3. Registration endpoint: find the session from the challenge or `authorization` value issued to it, not from the access cookie.
4. Registration offer: ES256 first; offer again on later `/auth/me` responses while unregistered.
5. Refresh endpoint: single-use challenges, with a used or unknown one answered by 403 and a new challenge; the next challenge sent in advance; a short deadline; the status-code rules; no empty 200 for a refusal; a proposed rule ending a session whose refresh carries a newer session's cookie.
6. A new sign-in: the browser neither replaces nor clears an earlier session that has a different identifier; sign-in routes stay in the session's scope, with the initiator condition as an open question for provider callbacks.
7. Timing: proactive refresh at 120 seconds and the 6-per-9-minutes signing quota bound the bound cookie's lifetime from below.
8. Logout: end the session before responding; the `Clear-Site-Data` decision is dropped, since the header would not end the session.
9. A profile copy on the same device keeps working; the protection is against a copy moved to another device.
10. Coverage: observed on this host (Chrome 158, Edge 159, ES256 and RS256).
11. Recommendation: the prototype is done; next is the implementation plan.

## What was not tested

- Playwright MCP's own Chrome over HTTPS (this session's MCP configuration offered no way to pass the certificate flag); DBSC under remote debugging was tested instead.
- A copy of a profile on another machine (needs a second machine with a TPM), and direct evidence that the key is bound to the TPM.
- Finding the registration's session from `authorization` when the registration request carries another session's cookie.
- A signed confirmation already being verified when a sign-in ends its session, and a refresh response delayed in the network after the server processed it.
- The proposed refresh rule for a request carrying a newer session's cookie.
- Any OAuth or OIDC provider flow, whether started from the SPA or at the provider, and `allowed_refresh_initiators`.
- What the browser does after a logout response clears a long-lived bound cookie.
- A registration that reuses an existing `session_identifier` (Chrome's source says it replaces the session).
- A 407 from the refresh endpoint, the five-round-trip limit, and `Clear-Site-Data` on a refresh response that also sets cookies.
- RS256 refreshes (every signed refresh in the runs used ES256), and a successful headless Chrome RS256 registration.
- The refresh-token path, including the grace window, alongside DBSC sessions (the prototype's token refresh has no grace window).
- Whether anything remains on the machine after a session ends or a profile is deleted, beyond the empty `certutil` listing in Q13.
- macOS, and Chrome's software-key testing mode.
- The DevTools Application panel's DBSC view.
