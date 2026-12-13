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
- **Chrome keeps every registered session and refreshes them together**, even several naming the same cookie, so an older session's refresh overwrote a newer sign-in's cookie. Sign-in ending the session named by its cookie fixed it in the prototype and is now in the design, with registration finding its session from the challenge or `authorization` value (used, but not tested against a mismatched cookie) and a proposed, untested refresh rule for a request carrying a newer session's cookie.
- **The server ends a session only through a refresh response** (termination instructions, or a status the browser treats as fatal). `Clear-Site-Data: "cookies"` clears cookies but leaves the DBSC session (and is ignored on refresh responses); `{"continue": false}` without `session_identifier` also ends a session, recorded as invalid instructions.
- **Timing.** Proactive refresh once the bound cookie has 120 s or less to live; 6 signatures per site per 9 minutes, registrations included (a seventh registration offer produced no request); each refresh request can hold the user's request for 20 s.
- **Chrome resends its cached signed proof** for the last challenge it saw; the prototype's first server accepted the replay, so challenges must be single-use. Sending the next challenge with each successful refresh makes refresh one round trip.
- **Status codes**: 403 with a challenge asks for a proof; 5xx, 429, 407 and network errors are temporary; other 3xx and 4xx responses delete the session; an empty 200 counts as success.
- **No attestation.** `aik_required` is ignored in Chrome 158 (its feature is off by default); Chrome 158 also sends no `aud` claim.
- **Edge 159 behaves the same**; headless Chrome matches a visible window. Key generation times (ES256 121 to 178 ms, RS256 1.6 to 2.2 s) are consistent with the TPM, which the protocol cannot prove. Chrome stores each session, with its key, in `<profile>\Default\Network\Device Bound Sessions`; a copy of the profile on the same machine still renewed the session.

## Gotchas discovered

- Chrome's DevTools protocol (`Network.enableDeviceBoundSessions` and its events) is the only practical way to see why a registration or refresh failed; Chrome 158 has no DBSC `chrome://` page. A small CDP recorder (shared tool `cdp-record`) captured them.
- Playwright MCP, as configured in this session, offered no way to give its Chrome the certificate flag, and its run-code sandbox cannot load Playwright to attach to another Chrome, so the tests drove scratch Chrome profiles through their DevTools HTTP endpoint (`/json/new`). A `&` in the URL passed to `/json/new` ends its query, so test URLs carried one parameter.
- With a bound cookie of 120 s or less, every in-scope request starts a proactive refresh, which can race and confound a test; the logout and `Clear-Site-Data` tests needed a longer cookie first.
- Each new sign-in in a profile spends signing quota; tests used fresh profiles to reset it.

## Review

Codex (`gpt-6.3-astra`), phrased as a factual-accuracy and correctness review against the run logs and Chromium source. Round 1: 15 major, 11 minor findings, mostly claims stronger than the runs showed (a proactive refresh read as a reaction to logout, a delayed refresh that never reached the signed exchange, a timing from a refused registration, `main` source cited as 158, the status-code classification); all were fixed by correcting the claims or listing the gap under "What was not tested".

## Quality checks

- `go vet` and `go test` of `dev/prototypes/dbsc` pass (proof verification tests). The main module was not built or tested: no file of it changed.
