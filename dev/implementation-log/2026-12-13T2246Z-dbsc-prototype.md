# DBSC prototype against Chrome and Edge on the development host

## What was built

| Item | Where |
|---|---|
| Test site for observing Device Bound Session Credentials (DBSC): sign-in, registration, refresh, logout, failure switches, JSON-lines logging; its own Go module, outside the main build | `dev/prototypes/dbsc/` |
| Results: the answer to each of the prototype design's fourteen questions, with log, DevTools and Chromium-source evidence | `dev/plans/2026-12-13-dbsc-prototype-results.md` |
| Corrections to the DBSC section and decisions of the device-binding design spike | `dev/plans/2026-12-13-session-device-binding-design.md` |
| Deferred-feature entry now waits only on Sam's decisions | `dev/deferred-features.md` §14 |

No production code. The test site's proof verification (ES256 and RS256 with golang-jwt v5, JWK parsing with the standard library) has unit tests.

## Key findings

- **Chrome reads DBSC headers only over valid TLS.** `URLRequestHttpJob::ProcessDeviceBoundSessionsHeader` returns unless the response came over TLS with a valid certificate, so `http://localhost` is ignored without any error or DevTools event. The prototype served HTTPS with a self-signed certificate, accepted in scratch profiles through `--ignore-certificate-errors-spki-list`. CVErt Ops's development setup will need HTTPS to exercise DBSC.
- **Chrome keeps every registered session with its own `session_identifier` and refreshes them together**, even several naming the same cookie (only a registration under an existing identifier replaces a session), so an older session's refresh overwrote a newer sign-in's cookie. Sign-in ending the session named by its cookie fixed it in the prototype and is now in the design, with registration finding its session from the challenge or `authorization` value (used, but not tested against a mismatched cookie) and a proposed, untested refresh rule for a request carrying a newer session's cookie.
- **The server ends a browser's DBSC session through a refresh response** (termination instructions, or a status the browser treats as fatal). `Clear-Site-Data: "cookies"` clears cookies but leaves the DBSC session (on a refresh response that set no cookies, it changed nothing); `{"continue": false}` without `session_identifier` also ends a session, recorded as invalid instructions.
- **Timing.** A session becomes eligible for a background refresh once the bound cookie has 120 s or less to live; 6 signatures per site per 9 minutes, registrations included (an offer that needed a seventh signature produced no registration request); each refresh request that holds the user's request times out after 20 s, and a refresh can take more than one.
- **Chrome resends its cached signed proof** for the last challenge it saw; the prototype's second server build accepted the replay, so challenges must be single-use. Sending the next challenge with each successful refresh makes the next refresh one round trip when the browser still holds it.
- **Status codes**: 403 with a challenge asks for a proof; 5xx, 429, 407 and network errors are temporary; other 3xx and 4xx responses delete the session; an empty 200 counts as success.
- **No attestation.** `aik_required` is ignored in Chrome 158 (its feature is off by default); Chrome 158 also sends no `aud` claim.
- **Edge 159 behaves the same**; headless Chrome matched a visible window with ES256 (its one RS256 registration was refused by the server, so headless RS256 is unconfirmed). Times from offer to registration request (ES256 122 to 179 ms, RS256 1.6 to 2.2 s) are consistent with the TPM, which the protocol cannot prove. Chrome stores each session, with its key, in `<profile>\Default\Network\Device Bound Sessions`; a copy of the profile on the same machine still renewed the session.

## Gotchas discovered

- Chrome's DevTools protocol (`Network.enableDeviceBoundSessions` and its events) is the only practical way to see why a registration or refresh failed; Chrome 158 has no DBSC `chrome://` page. A small CDP recorder (shared tool `cdp-record`) captured them.
- Playwright MCP, as configured in this session, offered no way to give its Chrome the certificate flag, and its run-code sandbox cannot load Playwright to attach to another Chrome, so the tests drove scratch Chrome profiles through their DevTools HTTP endpoint (`/json/new`). A `&` in the URL passed to `/json/new` ends its query, so test URLs carried one parameter.
- With a bound cookie of 120 s or less, in-scope requests start proactive refreshes, which can race and confound a test; the first `Clear-Site-Data` logout test was confounded this way, and the later `Clear-Site-Data` test moved the cookie to 600 s first.
- Each registration and each signed refresh in a profile spends signing quota; tests used fresh profiles to reset it.

## Review

Codex (`gpt-6.3-astra`), phrased as a factual-accuracy and correctness review against the run logs and Chromium source. Round 1: 16 major, 10 minor findings, mostly claims stronger than the runs showed (a proactive refresh read as a reaction to logout, a delayed refresh that never reached the signed exchange, a timing from a refused registration, `main` source cited as 158, the status-code classification). Round 2: 15 of those resolved and 11 partly; 8 major and 8 minor findings, among them that a registration under an existing `session_identifier` replaces that session (so "Chrome keeps every session" holds only for distinct identifiers), that provider callbacks usually have the provider as initiator, and that a signed confirmation after termination had in fact been exercised. Each was fixed by correcting the claim or listing the gap under "What was not tested" in the results.

## Quality checks

- `go vet` and `go test` of `dev/prototypes/dbsc` pass (proof verification tests). The main module was not built or tested: no file of it changed.
