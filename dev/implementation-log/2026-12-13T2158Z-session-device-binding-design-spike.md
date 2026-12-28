# Session device binding: design spike (DPoP and DBSC)

## What was built

| Item | Where |
|---|---|
| Design spike comparing four ways to bind browser sessions to the device: rotation only, DPoP binding of refresh tokens, DPoP binding of refresh and access tokens, and Device Bound Session Credentials (DBSC) | `dev/plans/2026-12-13-session-device-binding-design.md` |

No production code. The document recommends no DPoP, and DBSC when Sam wants device binding, with rotation only for every browser and session DBSC has not confirmed. It ends with the decisions Sam must make.

## Key findings

- **A non-extractable WebCrypto key is in a Chrome profile in plain text.** Tested on 2026-12-13 with Chrome 158 on Windows 11 in a throwaway Playwright profile: a P-256 key imported with `extractable: false` and stored in IndexedDB appeared as an unencrypted PKCS8 record in `Default/IndexedDB/<origin>.indexeddb.leveldb/000003.log`. Chromium's and Firefox's structured-clone serializers write the private key regardless of `extractable`; WebKit on Apple platforms wraps it with a Keychain-held key by default. So a software DPoP key does not resist an infostealer's profile copy in Chrome, which is the main reason DPoP is not recommended.
- **DPoP's `ath` claim does not fit HttpOnly cookies.** RFC 9449 §4.2 and §7 require each proof sent with an access token to carry the token's hash; the SPA cannot read the access cookie, so binding access tokens needs either a hash delivered by the server or a departure from the RFC.
- **DBSC needs a session concept the code lacks.** Nothing ties an access token, a refresh-token chain and a browser together today. The design adds a `browser_sessions` row and an `sid` claim, confirms a DBSC session at its first successful refresh (not at registration, whose outcome the server cannot observe), and retires the session's refresh tokens at confirmation under a session-row lock shared with `ConsumeRefreshToken` and the grace and reuse paths.
- **`csrfProtect` would refuse Chrome's DBSC requests**, which carry the access cookie without `X-Requested-By`; the DBSC endpoints need an exemption and their own checks.
- **Chromium requires `session_identifier` in termination instructions**; a bare `{"continue": false}`, which the draft allows, is rejected as an invalid session ID (`net/device_bound_sessions/session_json_utils.cc`).
- **Coverage (2026-12-13):** Chrome 147 on Windows, Chrome 149 on macOS, Edge 147 on Windows (W3C TPAC 2026 slides); origin trials removed and registration allowed by default for all sites (Chromium, 2026-03-16); Firefox negative, Safari no position.
- **No new dependency** for any option: golang-jwt v5 verifies ES256 and RS256, and Go 1.25+ `crypto/ecdsa.ParseUncompressedPublicKey` covers JWK parsing.

## Review

Three codex rounds (`gpt-6.3-astra`, one session), phrased as a factual-accuracy review. Round 1: 22 major, 13 minor; round 2: 16 major, 11 minor; round 3: 8 major, 4 minor. All were fixed, after checking each cited source; one round-1 citation (a Chromium commit offered for TPM algorithm support) did not support the point and was replaced with `crypto/unexportable_key_win.cc` (`GetBestSupported`). Three items are left as prototype checks rather than settled design: ending an earlier DBSC session when a new sign-in arrives without cookies, delayed confirmation responses, and whether Chrome's DBSC requests pass the proposed origin checks.

## Gotchas discovered

- `dev` moved during the spike (PRs #303 and #304 merged); "What exists today" was updated after merging `dev` into the branch.
- The DBSC drafts (editor's draft, first public working draft, explainer) and Chrome's developer guide differ in header parameters and JSON fields; Chromium source is the reference for what Chrome accepts.

## Quality checks

- Documentation only; no build or tests run.
