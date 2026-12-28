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

## Implementation verification, 2026-12-14

Task 14 of `dev/plans/2026-12-13-dbsc-implementation-plan.md` (the browser verification run): what Chrome and Edge did against the CVErt Ops implementation, branch `claude/dbsc-implementation` at `253446e6`. Runs between 07:21 and 07:49 UTC, and a follow-up run between 08:08 and 08:17 UTC at `cb0328b9` for what the first run could not produce: the OIDC callback through a local provider ([item 5, OIDC](#5-continued-oidc-sign-in-through-a-local-provider-chrome)) and the `403` challenge exchange ([403 exchange](#the-403-challenge-exchange-chrome)). Every time below is UTC. The Go tests of the plan remain the acceptance criteria for server behaviour; this section records the browsers' side.

### Setup

- **Browsers.** Chrome 158.0.8127.109 and Edge 159.0.4402.55 (`/json/version`), headless (`--headless=new`), each item in its own new scratch profile (`--user-data-dir` under the session's scratch directory, deleted afterwards), started with `--ignore-certificate-errors-spki-list=<pin>`, `--remote-debugging-port` and `--no-first-run`. The profile used for item 5 also had `--host-resolver-rules` mapping `github.com` and `*.github.com` to `~NOTFOUND`, so no request could reach GitHub.
- **Stack.** The backend binary built from `253446e6`, run with `serve` on `:8080` with `COOKIE_SECURE=true`, `DBSC_ENABLED=true`, `EXTERNAL_URL` and `FRONTEND_URL` set to `https://localhost:5173`, the feed scheduler and retention cleanup off, and dummy `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` values. Its own Postgres 18 container, migrated by the superuser, with the app connecting as `cvert_ops_app` (`NOBYPASSRLS`, created by `docker/init-app-role.sh`). Vite 8.3.5 over HTTPS with the `.dev-tls/` certificate from `scripts/dev-tls-cert.sh`, run with `DEBUG=vite:proxy`, which logs the arrival time of every request it proxies to the backend; that log is the request timeline below ("proxy" times), since the backend logs no access lines. All secrets were generated for the run; the accounts were test accounts in that database only.
- **Driving and observation.** Requests ran in the page through `Runtime.evaluate` (`fetch` with `X-Requested-By: CVErt-Ops`, as the runbook's "Signing in without a window" shows); a bound cookie was expired on demand with `Network.deleteCookies`. A CDP recorder per browser sent `Network.enable`, `Network.enableDeviceBoundSessions` and `Runtime.enable` and recorded `Network.deviceBoundSessionsAdded`, `Network.deviceBoundSessionEventOccurred`, the request and response events (with their `ExtraInfo` events: cookies sent, `Set-Cookie` received) and console messages. Server-side evidence: the `browser_sessions`, `dbsc_challenges` and `refresh_tokens` rows, the backend log, and `cvertops_dbsc_requests_total`. Session identifiers are abbreviated to 8 characters.
- **Logs** (JSONL per browser, backend, proxy and provider logs, final row and metric snapshots) were kept only for the session, in its temporary scratch directory. They are not in git and are not preserved; they held no secrets (request bodies were removed from the CDP logs, and the proxy logs recorded cookie names, never values). The first run's Vite proxy log was overwritten by the follow-up run; the first run's request times quoted below were read from it during the run.
- **Follow-up run.** The backend was built from an export of the committed tree at `cb0328b9` (`git archive`), and Vite ran from that export, so files being edited in the worktree were not used. A new scratch database and new secrets. The backend listened on `127.0.0.1:8081` behind a header-logging reverse proxy on `:8080` (the port Vite proxies to), which logged for each request the presence and length of `Secure-Session-Response`, `Sec-Secure-Session-Id`, `Sec-Fetch-Site`, the names of the cookies sent and set, and the `Secure-Session-Challenge` and `Location` response headers ("tap" times below); it never logged cookie values. The OIDC provider is described in item 5, OIDC. The `.dev-tls/` certificate had been regenerated at 08:02:45 between the runs, so the follow-up's browsers used the new pin.

### What Chrome stored at registration

Every registration in the run (eleven, ten in Chrome and one in Edge) produced the same session in CDP `creationEventDetails.newSession`: `refreshUrl` `https://localhost:5173/api/v1/auth/dbsc/refresh`; `inclusionRules` with origin `https://localhost:5173`, `includeSite: false` and two exclusions, `/assets/` (host pattern `*`) and `/api/v1/auth/dbsc/refresh` (host pattern `localhost`, added by Chrome); one cookie craving `{"name":"access_token","domain":"localhost","path":"/","secure":true,"httpOnly":true,"sameSite":"Lax"}`; `allowedRefreshInitiators` empty; an expiry 400 days ahead; and `cachedChallenge` set to the advance challenge from the registration response. This is what the runbook's "Inspecting the session" expects.

Each registration was preceded, in the same millisecond, by a `challengeEventDetails` event with `challengeResult: NoSessionMatch` for that advance challenge: Chrome reads the registration response's `Secure-Session-Challenge` header before the session exists. The session stores the challenge anyway (`cachedChallenge`), and every first refresh used it.

Offer to registration request (the offer's challenge creation on the server to the registration's arrival at the proxy): ES256 143 to 232 ms in Chrome, 199 ms in Edge; RS256 1.28 s.

### 1. Password sign-in, registration, confirmation, 25 minutes of use (Chrome)

Profile 1, user 1, session `b5e6d0f9`.

- Sign-in 07:23:07.929; offer 07:23:07.957; registration (ES256) stored 07:23:08.116, CDP `creationEventDetails` `fetchResult: Success` 07:23:08.139. The registration response set the 10-minute bound cookie (expiry 07:33:08).
- From 07:24:21 a page timer requested `GET /api/v1/auth/me` every 55 s: 27 requests until 07:48:11, all `200` except one `502` from Vite at 07:28:56, while the backend was restarting for item 2 (no DBSC request was involved).
- Renewals, each a CDP `refreshEventDetails` `refreshResult: Refreshed`, `fetchResult: Success`, `wasFullyProactiveRefresh: true`, each one request using the challenge sent in advance:

  | Cookie expiry | Last request that did not renew (time left) | Request that renewed (time left) | Refresh at proxy | Server renewal |
  |---|---|---|---|---|
  | 07:33:08 | 07:30:46.6 (141 s) | 07:31:41.6 (86 s) | 07:31:42.135 | 07:31:42.142, confirmation |
  | 07:41:42 | 07:39:01.6 (160 s) | 07:39:56.6 (105 s) | 07:39:56.652 | 07:39:56.666 |
  | 07:49:56 | 07:47:16.6 (160 s) | 07:48:11.6 (105 s) | 07:48:11.599 | 07:48:11.604 |

  Each renewal followed the first request made in the last 120 seconds of the cookie's life, and no earlier request started one (results Q5). The held request was not delayed: the refresh reached the server after the request that started it (537 ms after it the first time, 55 ms and 19 ms the next two times).
- Confirmation: at 07:31:42.142 `dbsc_confirmed_at` was set and the session's refresh token marked used with itself as replacement (retired). At 07:36 the profile's cookie jar held only `access_token` (expiry 07:41:42); the refresh cookie had been cleared.
- The run spanned three backend restarts (07:27:55, 07:28:50, 07:34:07; item 2 and item 8); every later renewal succeeded.

Result: observed as the plan expects.

### 2. RS256 (Chrome)

A scratch backend binary built with `registrationHeader` edited to offer `(RS256)` only; the edit was reverted with `git checkout` right after the build, before anything else ran. Profile 2, user 2, session `bd5ffe98`. The RS256 build served from 07:27:55 to 07:28:50.

- Sign-in 07:28:21.519, offer 07:28:21.577, registration stored 07:28:22.899 with `dbsc_alg` `RS256` (CDP `Success` 07:28:23.017).
- Back on the normal build, two refreshes forced by deleting the bound cookie and requesting `/api/v1/auth/me`: 07:29:35.810 (confirmation; refresh token retired) and 07:30:12.516. Both were held refreshes (`Refreshed`/`Success`, `wasFullyProactiveRefresh: false`), each one request with the advance challenge, and both held requests answered `200`.

Result: observed. This is the first RS256 refresh on this host (the prototype had none).

### 3. Sign-in as another user while the first session's cookie is near expiry (Chrome)

Profile 3. User 3 signed in at 07:30:47 (session `fcdf7744`, registered 07:30:47.468, not yet confirmed; cookie expiry 07:40:47).

- At 07:39:08.8, with 99 s left on the cookie, the page signed in as user 4. The login request (proxy 07:39:08.837) carried `access_token` and `refresh_token` of session `fcdf7744`. The server ended `fcdf7744` at 07:39:08.894 with reason `sign_in` and retired its refresh token; the login response set user 4's cookies (new session `d8225c16`).
- Session `fcdf7744`'s proactive refresh reached the proxy at 07:39:08.960, after the login and the following `/auth/me` had been answered, and was terminated: CDP 07:39:08.968 `FatalError`/`ServerRequestedTermination` (`wasFullyProactiveRefresh: true`), deletion reason `ServerRequested`. Its advance challenge stayed unused: the server answered termination because the session had ended.
- Session `d8225c16` registered at 07:39:09.165. At 07:39:33 `/auth/me` in that profile answered `200` as user 4: no overwrite.

Result: observed; no overwrite, the earlier session terminated. Which cookie the late refresh carried is not visible: Chrome's DBSC requests do not appear in the page's network events, and the server does not log request cookies.

### 4. The newer-session rule (Chrome)

Profile 4. The case needs an earlier session that is still live and wants a refresh while the browser holds a newer session's cookie. It was produced the way it arises in use: the earlier session's refresh fails temporarily when a sign-in is held for it.

- User 5 signed in at 07:30:50 (session `885cecc1`, registered 07:30:51.208).
- 07:33:26: a `CHECK` constraint added in the scratch database made every renewal of `885cecc1` fail. 07:33:35: the bound cookie deleted and a sign-in as user 6 started. Chrome held the login and refreshed `885cecc1`: `503` (backend ERROR `dbsc refresh: renew session`, constraint violation), CDP `ServerError`/`TransientHttpError`. The held login went ahead without an access cookie, so it ended nothing, and created session `8627bcde` (user 6), which registered at 07:33:35.460. The constraint was dropped at 07:33:55.
- At 07:41:41.98, with user 6's cookie 114 s from expiry, one `/auth/me` made both sessions refresh proactively. `885cecc1` reached the proxy at 07:41:41.984; the server consumed its advance challenge (issued 07:30:51, 10 min 51 s earlier, unused because the `503` rolled back) and, at 07:41:41.988, ended it with reason `sign_in` and retired its refresh token; CDP 07:41:42.005 `FatalError`/`ServerRequestedTermination`, deletion `ServerRequested`. `8627bcde` reached the proxy at 07:41:42.107 and renewed (and confirmed) at 07:41:42.110; CDP `Refreshed`/`Success`. At 07:42:22 `/auth/me` answered as user 6.

A consumed challenge followed by `sign_in` is the newer-session path: an already-ended session is terminated before its challenge is consumed, as in item 3. Result: observed; termination, and the newer session kept its cookie.

### 5. Provider sign-in with an earlier session (Chrome)

Profile 5, user 7, session `0cfc0117` (registered 07:30:55.886, not yet confirmed). GitHub with dummy client values; github.com unreachable by the resolver rule above.

- **Start.** 07:31:19.68: bound cookie deleted, then `Page.navigate` to `https://localhost:5173/api/v1/auth/oauth/github` (CDP initiator `other`; `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: navigate`, `Sec-Fetch-User: ?1`). Chrome held the navigation and refreshed first: refresh at the proxy 07:31:19.719, server renewal and confirmation 07:31:19.723, CDP `Refreshed`/`Success` (`wasFullyProactiveRefresh: false`) 07:31:19.750. The start request then reached the proxy at 07:31:19.751 carrying `access_token` (its only cookie; the confirming renewal had cleared the refresh cookie). The server ended `0cfc0117` at 07:31:19.756 with reason `sign_in` and answered `302` to `https://github.com/login/oauth/authorize?client_id=...&redirect_uri=https%3A%2F%2Flocalhost%3A5173%2Fapi%2Fv1%2Fauth%2Foauth%2Fgithub%2Fcallback&...`, clearing `access_token` and `refresh_token` and setting `oauth_state`. The GitHub request failed with `net::ERR_NAME_NOT_RESOLVED` (07:31:19.774); Chrome's error page retried it twice, failing the same way, before the page was sent to `about:blank`.
- At 07:40:54 a navigation to the SPA in that profile was held for a refresh of `0cfc0117`, which the server terminated (`FatalError`/`ServerRequestedTermination`, deletion `ServerRequested`).
- **Callback**: not produced with GitHub (no provider credentials, and no real third-party site may be used). Both kinds of callback were produced with OIDC and a local provider in the follow-up run (next section).

Result: start observed: Chrome refreshed the session before the start request, the start request carried its cookie, and the server ended it with `sign_in`.

### 5, continued: OIDC sign-in through a local provider (Chrome)

**Provider.** A mock OpenID Connect provider on this host: discovery, JWKS and token over plain HTTP at the issuer `http://127.0.0.1:7801` (the backend's back channel; it does not trust the self-signed certificate), and `/authorize` over HTTPS at `https://127.0.0.1:7802` with the `.dev-tls/` certificate, whose SAN includes `127.0.0.1`. `127.0.0.1` is a different site from `localhost`, so the provider is cross-site to `https://localhost:5173`. It signs RS256 ID tokens with the `nonce` from the authorization request, `aud` the client ID and `sub` a fixed subject. `/authorize` has two modes: `redirect` answers `302` to the callback at once (an uninterrupted redirect chain); `page` answers an HTML page with a Continue link to the callback (a navigation from the provider's own page). The backend's OIDC code (`internal/api/oauth_oidc.go`) fetches discovery with `oidc.NewProvider` and needs no development setting for a loopback issuer.

**Connection.** User 1's organization was set to the enterprise tier in the scratch database (SSO requires it), and user 1, its owner, created the connection through `POST /api/v1/orgs/{org_id}/sso` (issuer `http://127.0.0.1:7801`, client ID and a generated secret; connection `c7723e92`). User 1 linked the provider's subject to the account through the app's own link flow, `GET /api/v1/orgs/{org_id}/sso/link`, in a separate profile (`{"status":"linked"}`; `user_identities` row `oidc:c7723e92…`). Every OIDC sign-in below signs in user 1.

In each run session A was signed in with a password, registered and unconfirmed. Its bound cookie was deleted, then `/api/v1/auth/oidc/c7723e92-…/login` was opened from the address bar (`Page.navigate`).

**The start (all three runs).** The same as with GitHub: Chrome held the navigation and refreshed A (one request, with a proof and the refresh cookie), which confirmed A. The start request (`Sec-Fetch-Site: none`) carried A's new `access_token`. The server ended A with reason `sign_in` and answered `302` to the provider, clearing `access_token` and `refresh_token` and setting `oauth_state` and `oidc_nonce`:

| Run | Session A | A's refresh (tap) | Start (tap) | A ended (`sign_in`) |
|---|---|---|---|---|
| redirect | `26eb1191` (user 2) | 08:12:35.061 | 08:12:35.096 | 08:12:35.100 |
| page, click from script | `873fb88c` (user 3) | 08:13:34.484 | 08:13:34.531 | 08:13:34.539 |
| page, mouse click | `a6d4acb4` (user 5) | 08:14:50.093 | 08:14:50.126 | 08:14:50.131 |

**The callback.**

- **Uninterrupted redirect chain** (profile R). The provider's `/authorize` received the navigation at 08:12:35.142 (`Sec-Fetch-Site: none`, `Sec-Fetch-User: ?1`) and answered `302`. The callback was the next redirect of the same navigation: CDP `requestWillBeSent` 08:12:35.145, same request ID as the start, initiator type `other`, at the tap 08:12:35.152 with `Sec-Fetch-Site: none` and `Sec-Fetch-Mode: navigate`. It carried only `oauth_state` and `oidc_nonce`, no access cookie. Chrome did not hold it: no DBSC event came between the start and the callback. The server exchanged the code (provider token request 08:12:35.167), created session `6f621e1d` for user 1 (08:12:35.202) and redirected to the SPA with its cookies. The SPA's `/auth/me` carried the offer, and `6f621e1d` registered at 08:12:35.846.
- **Navigation from the provider's page, clicked from script** (profile P). The provider page was served at 08:13:34.562. At 08:13:41.854 the link was clicked with `element.click()` through `Runtime.evaluate`. Callback: CDP 08:13:41.862, initiator type `script`, `hasUserGesture: false`, `Referer: https://127.0.0.1:7802/`, `Sec-Fetch-Site: cross-site`, no `Sec-Fetch-User`. Only `oauth_state` and `oidc_nonce` were sent, it was not held, and session `c93594ce` (user 1) was created at 08:13:41.926 and registered at 08:13:42.387.
- **Navigation from the provider's page, mouse click** (profile P2). At 08:15:11.45 the link was clicked with `Input.dispatchMouseEvent` (pressed and released at the link). Callback: CDP 08:15:11.459, initiator type `other`, `hasUserGesture: true`, `Referer: https://127.0.0.1:7802/`, `Sec-Fetch-Site: cross-site`, `Sec-Fetch-User: ?1`. Only `oauth_state` and `oidc_nonce` were sent, it was not held, and session `eb3a0a15` (user 1) was created at 08:15:11.546 and registered at 08:15:12.026.

In all three runs Chrome still had session A in its store after the sign-in, with no access cookie of its own; nothing refreshed A during the observation. The GitHub run above shows what follows: A's next refresh is terminated, because the start ended it on the server.

Result: observed for both kinds of callback. No callback carried an access cookie or was held for a DBSC refresh; the start ended A with `sign_in` each time; each callback created and registered a new session for the provider's user.

### 6. Logout with an expired bound cookie (Chrome)

Profile 6, user 8, session `6d8db1c0` (registered 07:32:04.459).

- 07:32:50.07: bound cookie deleted, then `POST /api/v1/auth/logout`. Chrome held it and refreshed: refresh at the proxy 07:32:50.100, renewal and confirmation 07:32:50.102, CDP `Refreshed`/`Success`. The logout reached the proxy at 07:32:50.128 with the new `access_token`; the server ended the session at 07:32:50.137 (reason `logout`) and the response (`200`) cleared `access_token` and `refresh_token`.
- 07:33:01: the next request (`/auth/me`) was held; the refresh (proxy 07:33:01.026) was terminated: CDP `FatalError`/`ServerRequestedTermination`, deletion `ServerRequested`. The held request went on with no cookie and got `401`.

Result: observed as the plan expects.

### 7. Renewal before confirmation (Chrome)

Profile 7, user 9, session `f845ec7a` (registered 07:32:07.687, unconfirmed). 07:32:27.32: bound cookie deleted, then a navigation to `https://localhost:5173/`, which loads the SPA and its API client. Chrome held the navigation and refreshed through DBSC: refresh at the proxy 07:32:27.351, renewal and confirmation 07:32:27.362 (refresh token retired), CDP `Refreshed`/`Success` 07:32:27.445. The page and the SPA's `/auth/me` (07:32:27.736, `200`) went out with the new cookie. The SPA did not call `/api/v1/auth/refresh`.

Result: observed; the mechanism was a DBSC refresh held by Chrome, which also confirmed the session.

### 8. Backend restart and a refresh endpoint answering 503 (Chrome)

- **Restart.** The backend was stopped and started at 07:34:07 (answering at 07:34:08). Profile 8, user 10, session `4eb5e273` (registered 07:32:11.292 under the previous process): a refresh forced at 07:34:20 succeeded (renewal and confirmation 07:34:20.612). Item 1's session also renewed normally after all three restarts.
- **503.** 07:34:38: a `CHECK` constraint made renewals of `4eb5e273` fail. Two refreshes forced at 07:34:53 and 07:35:03 both got `503` (backend ERROR `dbsc refresh: renew session` each time); CDP `ServerError`/`TransientHttpError` with `failedRequest` `responseError: 503` and the problem body `{"title":"Service Unavailable","status":503,"detail":"refresh temporarily unavailable"}`. Each held `/auth/me` went on without the cookie and got `401`; the session stayed in Chrome. Both refreshes were forced: the one at 07:35:03 was started by a second `/auth/me` request, made while the cookie was still missing, 10 s after the first failure. Chrome made it at once, so it did not hold back the refresh after the first temporary failure. Chrome started no refresh of its own between the requests.
- **Recovery.** Constraint dropped at 07:35:26. The next request, at 07:35:36, was held and the refresh succeeded (renewal 07:35:36.184, CDP `Refreshed`/`Success`), one request using the advance challenge that the failed attempts had not consumed.

Item 4 produced the same temporary result for a held sign-in. Result: observed; the session survived both.

### Edge 159

Edge profile, user 2, session `89c88d5b`. Sign-in 07:36:21.816, ES256 registration stored 07:36:22.061 (CDP `Success`, with the same stored session as Chrome, above), and a held refresh forced at 07:36:40: renewal and confirmation 07:36:40.568, CDP `Refreshed`/`Success`, refresh token retired. Result: observed, the same as Chrome for registration and a held refresh. The other cases were not run in Edge (see "Not observed").

### The 403 challenge exchange (Chrome)

Follow-up run, profile B, user 4, session `6f62b773` (registered 08:12:22.986, unconfirmed). Times are at the tap unless marked CDP.

- **A proof for an unknown challenge.** At 08:15:34 both of the session's `dbsc_challenges` rows (the used registration challenge and the unused advance challenge Chrome held) were deleted in the scratch database. At 08:15:44.34 the bound cookie was deleted and `/auth/me` requested. Chrome held it and refreshed:
  1. 08:15:44.411 `POST /api/v1/auth/dbsc/refresh` with `Sec-Secure-Session-Id` and `Secure-Session-Response` (202 bytes: the proof for the deleted challenge) and the refresh cookie → `403` with `Secure-Session-Challenge` and a fresh challenge (created 08:15:44.503). CDP 08:15:44.538 `challengeEventDetails` `Success` with that challenge.
  2. 08:15:44.557 the same request with a proof for the fresh challenge → `200`, setting `access_token` and clearing `refresh_token`, with the next challenge. Server renewal and confirmation 08:15:44.557. CDP 08:15:44.576 `Refreshed`/`Success`, `wasFullyProactiveRefresh: false`.
  3. The held `/auth/me` answered `200` with the new cookie.
- **No proof at all.** The browser was stopped (process killed) and started again on the same profile at 08:16:05. Its `deviceBoundSessionsAdded` (08:16:10.737) listed the session with `cachedChallenge: null`: Chrome does not keep the challenge across a restart. The access cookie was absent after the restart, so the navigation to the SPA at 08:16:21.5 was held:
  1. 08:16:21.508 refresh with `Sec-Secure-Session-Id` and no `Secure-Session-Response` → `403` with a fresh challenge. CDP 08:16:21.583 `challengeEventDetails` `Success`.
  2. 08:16:21.613 signed retry → `200`. CDP 08:16:21.686 `Refreshed`/`Success`.
  The next forced refresh, 08:16:28.104, was one request again, with the challenge sent in advance by that `200`.

The killed browser also lost its most recent cookie changes: the refresh cookie that the 08:15:44 renewal had cleared was back after the restart and was sent at 08:16:21, and the renewal cleared it again. This comes from killing the process, which the test did; it is not something Chrome or the server does in normal use.

Result: observed. Both `403` cases match the runbook's exchange steps 4 to 6.

### Server-side counts

`cvertops_dbsc_requests_total` for the last backend process of the first run (07:34:07 to the end): refresh `accepted` 6, `temporary` 2, `terminated` 3; register `accepted` 2. These match the refreshes and registrations recorded above for that period. Over the whole first run Chrome reported 11 registrations and 19 refreshes (CDP `creationEventDetails` and `refreshEventDetails`): item 1: 3, item 2: 2, item 3: 1, item 4: 3, item 5: 2, item 6: 2, item 7: 1, item 8: 4, Edge: 1. Each was one request. The Vite proxy log, counted at 07:43, held 11 registration requests and 18 refresh requests, one for each refresh recorded by then, and it later logged item 1's third renewal at 07:48:11 as the nineteenth. No refresh needed a `403` round trip, and item 4 had one `503` and no retry before the constraint was dropped. The follow-up run's backend counted refresh `accepted` 6 and `challenge` 2, and register `accepted` 8. These match the start refreshes of item 5 (OIDC), the three renewals and two `403`s of the 403 exchange, and the registrations of the setup profile, the three A sessions, profile B and the three OIDC sessions. No `auth.dbsc_proof_invalid` event was recorded and the backend logged no refused proof; its only DBSC log lines are the three `dbsc refresh: renew session` errors caused on purpose in the first run: one in item 4 (07:33:35) and two in item 8 (07:34:53 and 07:35:03).

### Not observed

- **The GitHub and Google callbacks:** no provider credentials exist, and no real third-party site may be used. Their start was observed with GitHub and dummy client values, and both kinds of callback were observed with OIDC and a local provider. The OAuth callbacks finish through the same `finishProviderSignIn` as OIDC, but their browser side was not observed.
- **A real provider's own pages** (its sign-in and consent screens): the local provider's page with one link stood in for them.
- **An idle page not renewing:** item 1 kept the page active throughout, as the plan asks; the idle case was not run.
- **Which cookie a late proactive refresh carried** (item 3): not visible from the page or the server logs.
- **Two concurrent refreshes from two tabs:** not attempted, as the plan says.
- **Edge beyond registration and a held refresh:** logout, termination, a `503` refresh, the newer-session rule, RS256, and renewal timing over 25 minutes were run only in Chrome.

### Differences from the runbook and the plan's expectations

1. The runbook's table of `challengeEventDetails` values listed only `Success` (the runbook has since been updated). Every registration also produced `NoSessionMatch` for the registration response's advance challenge, immediately before the session was created, without any effect: the session kept that challenge and used it.
2. Under the Vite dev server the SPA's scripts are served from `/src/`, `/node_modules/.vite/` and `/@vite/client`, which are inside the DBSC scope (only `/assets/` is excluded). With an expired bound cookie a page load in development holds those requests too; the exclusion that keeps static files out of the scope applies to the production build. This affects only local testing.
3. All local profiles share the sign-in limiter (10 a minute per address, burst 10) as well as the DBSC per-IP limit, because every request reaches the backend from the loopback address. The SPA's `/login` page calls `/api/v1/auth/refresh` on load, which spends that budget: opening the SPA in eight profiles at 07:27 left room for four account registrations before `429`. The runbook's "Rate limits" described only the DBSC limiters (the runbook has since been updated).
4. Two unexplained delays, neither affecting a result: one registration (profile 4, 07:30:50.714 at the proxy) took 494 ms in the server, where the other ten took 3 to 42 ms; and one backend start (07:28:50) took 14 s before it answered, where the others took under 1 s.
5. Results Q9 leaves open whether Chrome holds a provider callback for a refresh, and expects that an uninterrupted redirect chain may keep the site as its initiator. Chrome held neither kind of callback, although the earlier session was still in its store with no access cookie: not the redirect chain (whose start it had held; `Sec-Fetch-Site: none` on every hop, through the cross-site provider), and not the navigation from the provider's page (`Sec-Fetch-Site: cross-site`, with or without a user gesture). The design does not depend on it, as the plan says, because the start request ends the earlier session.
6. Chrome does not keep a session's challenge across a browser restart (`cachedChallenge: null` after the restart), so the first refresh after a restart carries no proof and takes a `403` round trip. The runbook's exchange step 4 described this case ("If Chrome holds no challenge for the session") without saying when it arises (the runbook has since been updated); results Q13 saw the same after a profile copy.

Everything else matched the runbook: the wire behaviour, the `403` exchange for an unknown challenge and for no proof, the inclusion rules and cookie craving it predicts, the status-code table for `200`, termination and `503`, the confirmation and refresh-cookie clearing, the `503` with an ERROR log on a store failure, and the metric outcomes.
