# Binding browser sessions to the device: design spike

Date: 2026-12-13. Branch: `claude/dpop-dbsc-design-spike-09336b`, from `dev` at `99ea2299`. No production code.

This document compares four ways to stop a copied browser session from working on another device, recommends one, and lists the decisions Sam must make. The four options:

- **Rotation only:** keep what exists (refresh-token rotation with reuse detection, the 60-second grace window, the cross-tab refresh lock) and add nothing.
- **Refresh-only DPoP:** bind each refresh token to a key pair the SPA holds, with proofs in the style of RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession). Access tokens stay as they are.
- **Full DPoP:** bind both refresh and access tokens to the key, so every authenticated API request carries a proof.
- **DBSC:** Device Bound Session Credentials, a W3C draft that Chrome ships. The browser holds a hardware-backed key and keeps a short-lived session cookie fresh by proving possession of it to the server.

Every external claim links its source. "Read 2026-12-13" applies to all web sources.

## Summary

| | Rotation only | Refresh-only DPoP | Full DPoP | DBSC |
|---|---|---|---|---|
| Copied browser profile (infostealer) | Copier gets a 7-day session | **No protection**: the key is in the profile in plain text (tested, below) | **No protection**, same reason | Protected where Chrome registered a session: the copier gets the access cookie only, for its remaining lifetime (at most 15 minutes) |
| Copied cookies only (no IndexedDB) | Copier gets a 7-day session; detected only if the copier and the user refresh more than 60 s apart in some round | Copier gets the access cookie only (at most 15 minutes) | Copier gets nothing | Copier gets the access cookie only (at most 15 minutes) |
| XSS in the SPA | Acts in the page; cannot read the HttpOnly tokens | No change | No change | No change |
| Malicious extension with access to the site | Can read the HttpOnly cookies and act in the page | Can act in the page and sign proofs there; cookies alone are not enough off the device | Same | Can act in the page and read each fresh access cookie while installed |
| Network attacker | TLS, HSTS and `Secure` cookies already apply | Little added | Little added | Little added |
| Browsers covered | All | All current browsers in a secure context | All current browsers in a secure context | Chrome on Windows with a TPM; macOS rolling out; no Firefox, Safari or mobile |
| Size | None | About one PR the size of scarson/CVErt-Ops#298 | About two such PRs | About one such PR, plus manual testing on real hardware |
| New dependencies | None | None | None | None |

**Recommendation:** do not build DPoP. Build DBSC when Sam wants device binding, with rotation only as the behaviour for every browser that does not register a DBSC session. Until then, rotation only is defensible: RFC 9700 accepts rotation as the protection for a public client's refresh tokens. The reasoning is in [Recommendation](#recommendation), and the decisions are in [Decisions for Sam](#decisions-for-sam).

## What exists today

Facts from the code on `dev` at `99ea2299`:

- **Tokens and cookies.** Sign-in sets two HttpOnly, SameSite=Lax cookies (`authCookies`, `internal/api/auth.go`): `access_token` (path `/`, 15 minutes, `accessTokenTTL`) and `refresh_token` (path `/api/v1/auth`, 7 days, `refreshTokenTTL`). `Secure` follows `COOKIE_SECURE`. Both are HS256 JWTs signed with the server's secret (`internal/auth/jwt.go`). The access token carries user ID, `token_version` and a `token_type`; the refresh token also carries its row's JTI.
- **Refresh-token rows.** `refresh_tokens` (migration `000006_create_refresh_tokens`) has `jti`, `user_id`, `token_version`, `expires_at`, `used_at`, `replaced_by_jti` and `created_at`. There is no per-device or per-session column.
- **Refresh.** `refreshHandler` (`internal/api/auth.go`) parses the refresh cookie, reads the row and, if the row is unused and `token_version` matches, consumes it atomically and issues a new pair (`ConsumeRefreshToken`, PR scarson/CVErt-Ops#295). A used token presented within 60 seconds (`gracePeriod`) gets the existing replacement re-signed, with nothing consumed (`refreshGrace`). A used token presented later increments `token_version`, which ends every session of the user, and writes a critical `EventAuthTokenReuseDetected` security event. PLAN.md §7.1 (session strategy: rotation, grace window, theft detection) records the accepted trade-offs, including that a thief who refreshes within 60 seconds of the user in every round shares the session undetected. A concurrent session is shortening the grace window to 30 seconds.
- **Cross-tab lock.** Commit `8f0b91e1` (branch `claude/heuristic-moser-6846ad`, not yet on `dev`) runs the SPA's refresh under the Web Locks API (`navigator.locks`, lock name `cvert-ops-refresh`), and a tab that waited checks `/auth/me` before refreshing. Without the API it refreshes unlocked and relies on the grace window.
- **Authenticated requests.** `RequireAuthenticated` (`internal/api/middleware_auth.go`) accepts an `Authorization: Bearer` API key, or else the `access_token` cookie. For the cookie it parses the JWT and checks that the user is enabled and not forced to reset the password. It does not read `refresh_tokens`: access tokens are stateless.
- **Where full tokens are issued.** `issueFullAuthTokens` (`internal/api/auth_mfa.go`) is called by password sign-in (through `issueSignInTokens`), MFA verification, MFA enrolment under a mandate, and the forced password change (`internal/api/auth.go`). All of these are `fetch` calls from the SPA. The GitHub, Google and OIDC callbacks end in `finishProviderSignIn` (`internal/api/oauth_helpers.go`), which sets the cookies on a 302 redirect: a top-level navigation, not a `fetch`. The SPA starts provider sign-in by setting `window.location.href` (`web/src/views/LoginView.vue`).
- **SPA client.** `web/src/lib/api/client.ts` uses openapi-fetch with `credentials: 'include'`, adds `X-Requested-By` to unsafe methods (CSRF check), and on a plain 401 refreshes once (single-flight within a tab) and retries. Two other places call `fetch` directly: the refresh call itself and the doctor page (`web/src/views/admin/AdminSystemView.vue`). The SPA never sees a token: both cookies are HttpOnly.
- **CSP.** The server sends `script-src 'self'` with no inline scripts (`internal/securityheaders`, PR scarson/CVErt-Ops#294). HSTS comes from Caddy.

## The threats, in this setup

1. **A copy of the browser profile.** Infostealer malware running as the user copies the profile directory to its operator, who loads it in another browser. This document assumes the copier can use whatever the copy holds, and does not rely on Chrome's at-rest encryption of its cookie store. Google names cookie theft by malware as the problem DBSC addresses ([Google blog, 2026-04-09](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/)); HttpOnly does nothing against it.
2. **A copy of the cookies alone.** Anything that yields the cookie values but not the site's IndexedDB: an extension that reads cookies through the extensions API, a HAR file or proxy log that records request headers, or a stealer that takes the cookie store but not the site's storage. Whether a particular stealer takes IndexedDB is a property of that stealer, not of our design.
3. **XSS.** Script running in the SPA's origin. The HttpOnly cookies keep the tokens out of its reach, but it can make any request the user can, from the page, while the page is open.
4. **A malicious extension.** Chrome's [cookies API](https://developer.chrome.com/docs/extensions/reference/api/cookies) returns HttpOnly cookies (its `Cookie` type has an `httpOnly` field), given host permission for the site. An extension with host permission can also run scripts in the page, so it can do anything threats 2 and 3 can.
5. **A network attacker.** TLS, HSTS and `Secure` cookies already stop an on-path attacker. A deployment that sets `COOKIE_SECURE=false` and serves plain HTTP is outside this document: neither DPoP's WebCrypto (below) nor DBSC works there.

## Evidence: a non-extractable WebCrypto key is in the profile in plain text

DPoP in a browser rests on a WebCrypto key pair created with `extractable: false` and kept in IndexedDB so that it survives reloads. Non-extractable stops script from exporting the key; it says nothing about disk.

- **The WebCrypto specification says so.** [Web Cryptography, §6.2 "Security considerations for authors"](https://w3c.github.io/webcrypto/#security-developers) states that the API does not guarantee key material will not be persisted to disk, possibly unencrypted, or that it is inaccessible to other applications running with the browser's privileges.
- **Chromium serializes the private key bytes.** When a `CryptoKey` is stored in IndexedDB it goes through structured clone. [`V8ScriptValueSerializerForModules::WriteCryptoKey`](https://chromium.googlesource.com/chromium/src/+/main/third_party/blink/renderer/bindings/modules/v8/serialization/v8_script_value_serializer_for_modules.cc) writes the key data returned by `SerializeKeyForClone` with no branch on `extractable`; the flag is written as one bit of the usages word. For EC keys the serialized data is SPKI or PKCS8 ([`components/webcrypto/algorithms/ec.cc`](https://chromium.googlesource.com/chromium/src/+/main/components/webcrypto/algorithms/ec.cc), `DeserializeKeyForClone`).
- **Firefox does the same.** [`CryptoKey::WriteStructuredClone`](https://github.com/mozilla-firefox/firefox/blob/main/dom/crypto/CryptoKey.cpp) writes the private key as PKCS8 when one is present, with no check of `extractable`.
- **Tested on this host, Chrome 158 on Windows 11.** In a throwaway Playwright Chrome profile, on `https://example.com`, a P-256 private key was imported with `extractable: false` (confirmed by reading `key.extractable`) and stored in IndexedDB. The profile file `Default/IndexedDB/https_example.com_0.indexeddb.leveldb/000003.log` then contained the key as a plain PKCS8 structure (`308187020100301306072a8648ce3d0201…0420` followed by the 32-byte private scalar). The value was not encrypted. The probe database was deleted afterwards. Firefox was not tested on disk; its serializer, above, writes the same PKCS8.

Conclusion: a copy of a Chrome profile carries a DPoP key in plain text, and the copier can sign proofs with it from any machine. A software DPoP key does not resist threat 1. It does resist threat 2, because a cookie copy without IndexedDB has no key.

DBSC is designed for this gap. Chrome creates its key in the TPM on Windows and the Secure Enclave on macOS, and does not register a session on a device without such hardware ([Google blog, 2026-04-09](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/); [Chrome developer guide](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)). The same blog says Google is exploring software keys for devices without secure hardware; those would face the same problem as a DPoP key.

## Rotation only (no change)

**Protects against.** Threats 1 and 2 only through reuse detection: when the copier and the user each refresh, the second to present a used token more than 60 seconds (soon 30) after its use ends every session and raises a critical security event. PLAN.md §7.1 records that since PR scarson/CVErt-Ops#295 a copier who always refreshes within the window of the user is not detected, and that the copier needs the refresh cookie within the window of its use and then to match refresh times it cannot observe. A copier who holds the profile while the user is away (laptop closed) refreshes alone and is not detected until the user returns; the user's next refresh then presents a used token and ends both sessions. No protection against threats 3 and 4 beyond HttpOnly and CSP.

**Coverage.** All browsers.

**Standards.** [RFC 9700 §2.2.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2.2) requires refresh tokens of public clients to be sender-constrained *or* rotated. Rotation with reuse detection meets it; [§4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) describes the same mechanism and its cost (the legitimate client has to sign in again).

**Changes, size, risk.** None.

## Refresh-only DPoP

[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) defines DPoP for OAuth: the client sends a `DPoP` header holding a JWT ("proof") signed with its private key, with the public key in the JWT header, the request's method (`htm`) and URL (`htu`), a fresh `jti` and an issue time (`iat`) ([§4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)). The server checks the signature, those claims, an acceptable `iat` window and `jti` replay ([§4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3), [§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)), and binds tokens to the key's JWK SHA-256 thumbprint (`jkt`, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)). For public clients [§5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5) requires the refresh token to be bound to the key and the binding to be checked at every refresh; issuing Bearer access tokens then binds the refresh token alone, which is this option.

CVErt Ops is not an OAuth authorization server, and its tokens travel in cookies, which RFC 9449 does not mention. This option borrows the proof format and checks; it is not RFC 9449 interoperability, and does not need to be, because the only client is our SPA.

**Protects against.**
- Threat 1: nothing (see the evidence above). The copier has the refresh cookie and the key.
- Threat 2: the copier gets the access cookie, usable for its remaining lifetime of at most 15 minutes, and cannot refresh. This also removes the accepted grace-window exposure for such a copier: the grace path would require a proof too.
- Threat 3: nothing new. [RFC 9449 §11.4](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.4) says that code running in the client can create proofs while the client is online; the non-extractable key only stops it from taking the key away. XSS here can already act through the page, and cannot read either cookie, with or without DPoP.
- Threat 4: an extension that only reads cookies is reduced to threat 2. One with host permission signs proofs in the page, like XSS.
- Threat 5: little. TLS already protects the proof and the cookie in transit. Proof `jti` replay checks stop a recorded request (for example in a HAR file) from being replayed within the window.

**Coverage.** Every current browser implements ECDSA signing in `SubtleCrypto` ([MDN compat data](https://github.com/mdn/browser-compat-data/blob/main/api/SubtleCrypto.json): Chrome 37, Edge 79, Firefox 34, Safari 7). `crypto.subtle` exists only in secure contexts ([WebCrypto, `Crypto` interface](https://w3c.github.io/webcrypto/#crypto-interface)): HTTPS, or `http://localhost`. Safari deletes a site's script-writable storage, IndexedDB included, after seven days of Safari use without interaction with the site ([WebKit blog, 2020-03-24](https://webkit.org/blog/10218/full-third-party-cookie-blocking-and-more/)); that equals the refresh-token lifetime, so it rarely ends a session early. Wherever the key is lost (cleared site data, Safari's cap, a new private window), the next refresh fails and the user signs in again.

**Server changes.**
- A proof verifier in `internal/auth`: parse with golang-jwt (`jwt.WithValidMethods([]string{"ES256"})`, the existing rule that every parse names its methods), take the public key from the `jwk` header (P-256 only, rejecting a JWK that carries a private member), check `typ` `dpop+jwt`, `htm`, `htu` against the server's public URL, `iat` within a short window, and compute the RFC 7638 thumbprint. `htu` must match the URL the browser used, which behind Caddy means a configured public origin; a wrong value would refuse every refresh, so it needs a startup check or a doctor check.
- Replay: a table of seen proof `jti` hashes with an expiry, inserted with `ON CONFLICT DO NOTHING`, rejecting a duplicate, cleaned by the retention job. Refresh is rare (about once per access-token lifetime per browser), so a database write per refresh costs little, and a shared table works with several server instances, which [§11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) notes in-memory caches do not. Server-provided nonces ([§8](https://www.rfc-editor.org/rfc/rfc9449.html#section-8)), which stop proofs signed in advance by script in the page, add a round trip and protect against threat 3 only, which this option does not address anyway; leave them out.
- Schema: `refresh_tokens.dpop_jkt text`. `ConsumeRefreshToken` copies it to the replacement row. The grace path compares against the presented row's value.
- Binding at issuance: the requests that issue full tokens by `fetch` (password sign-in, MFA verification, MFA enrolment, forced password change) carry a proof, and the new row stores its thumbprint. The provider callbacks are navigations and cannot carry a header. Following [RFC 9449 §10](https://www.rfc-editor.org/rfc/rfc9449.html#section-10) (the `dpop_jkt` authorization request parameter), the SPA adds the key's thumbprint to the start URL, the start handler keeps it beside the `oauth_state` value, and the callback binds the session to it.
- Refresh: verify the proof before any row logic, so a holder without the key can neither refresh nor trigger the theft branch (which would let anyone holding an old cookie end every session of the user). Then require the proof's thumbprint to equal the row's.
- Logout needs no proof: it only ends access.
- Nothing changes in `RequireAuthenticated`, API keys, or access tokens.

**SPA changes.** A small module that gets or creates the key pair in IndexedDB, under a Web Lock so two tabs signing in at once do not create two keys, and builds proofs. `crypto.subtle.sign` with ECDSA returns the raw `r||s` signature that JWS ES256 uses, so no library is needed. `refreshTokens()` and the four sign-in calls add the `DPoP` header; the provider buttons add the thumbprint parameter. A new key at each sign-in, deleted at sign-out.

**Interaction with what exists.** Rotation and reuse detection stay; they still matter against threat 1. The grace window and the cross-tab lock stay as they are; all tabs share one origin and one key, so the lock serializes refreshes that all sign with the same key. API keys are unaffected. MFA and SSO sign-in are covered by the binding rules above; the pending-token steps (MFA challenge, enrolment) bind at the step that issues full tokens.

**New dependencies.** None. golang-jwt/jwt v5 (already a direct dependency) verifies ES256; Go's `crypto/ecdsa.ParseUncompressedPublicKey` (Go 1.25 and later; the module uses 1.27) builds the key from the JWK coordinates; the thumbprint is a SHA-256 over a fixed JSON string. `go-jose/go-jose/v4` is already in `go.mod` as an indirect dependency of the OIDC library; making it direct is not needed, and would need `/dependency-check` if proposed.

**Size and risk.** About one PR the size of scarson/CVErt-Ops#298 (federated MFA: +3,777/−405 lines, 63 files), most of it tests: the verifier and its negative cases, the migration, the binding at five issuance points, the grace path, the replay table, and SPA unit tests. Risk: a misconfigured public origin or clock skew refuses every refresh and signs everyone out each 15 minutes; a new cryptographic verification path in the auth code; one more way to lose a session (lost key). The benefit is limited to threat 2.

## Full DPoP

Refresh-only DPoP plus a proof on every cookie-authenticated request.

**Protects against.** As refresh-only DPoP, and in addition a copied access cookie without the key is useless: threat 2 gets nothing instead of 15 minutes. Threat 1 still gets everything.

**Coverage.** As refresh-only DPoP.

**Changes beyond refresh-only DPoP.**
- Access JWTs carry a `cnf.jkt` claim ([RFC 9449 §6.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-6.1)), and `RequireAuthenticated` verifies a proof on every cookie request and rejects a bound token without one.
- `ath`: [§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1) requires every proof sent with an access token to carry the token's hash. The SPA cannot read the HttpOnly access cookie, so it cannot compute it. Either the server returns the hash in each token-issuing response and the SPA shares it across tabs (in-memory state does not survive a reload, and another tab may have refreshed), or proofs leave `ath` out, which departs from the RFC. Leaving it out loses little here: the cookie and the proof travel in the same request.
- Replay on every request: a database write per API call, an in-memory cache per instance (which does not hold across instances), or server nonces (an extra 401 round trip whenever the nonce changes). Each has a cost on the hot path that refresh-only DPoP does not.
- SPA: an openapi-fetch middleware signs every request, the retry in `refreshMiddleware` re-signs (a cloned request carries the old proof and `jti`), and the direct `fetch` calls (the `/auth/me` check under the cross-tab lock, the doctor page) sign too. Any future authenticated download link, `<img>` or `EventSource` cannot carry the header and would need another mechanism.

**Interaction.** As refresh-only DPoP. API keys are unaffected, because `RequireAuthenticated` takes the `Authorization: Bearer` path before it reads cookies.

**New dependencies.** None.

**Size and risk.** About two PRs the size of scarson/CVErt-Ops#298. Every request depends on the proof path, so a fault in it (clock skew, a missed call site, a replay-store error) breaks the whole app rather than refresh alone. The added benefit over refresh-only DPoP is at most 15 minutes of a copied access cookie, under threat 2 only.

## DBSC

[Device Bound Session Credentials](https://w3c.github.io/webappsec-dbsc/) (W3C Web Application Security editor's draft, 2026-12-09; [first public working draft](https://www.w3.org/TR/dbsc-1/), 2025-08-21; [explainer](https://github.com/w3c/webappsec-dbsc)). The protocol, in outline:

1. On some response, the server sends a `Secure-Session-Registration` header naming the algorithms it accepts, a registration path and a challenge.
2. The browser creates a key pair (Chrome: in the TPM or Secure Enclave) and posts a JWT (`typ` `dbsc+jwt`, the public key in the header, the challenge as `jti`) in a `Secure-Session-Response` header to that path.
3. The server stores the public key and answers with JSON: a session identifier, a refresh URL, the scope (origin, path rules) and the cookies the session keeps fresh (name and attributes).
4. When a listed cookie is missing or expired, the browser holds the requests in scope and calls the refresh URL with `Sec-Secure-Session-Id`. The server answers 403 with a `Secure-Session-Challenge`; the browser signs it and retries; the server sets a new short-lived cookie. A server can send the next challenge ahead of time to save the round trip.
5. The server ends a session by answering a refresh with `{"continue": false}` or with `Clear-Site-Data`.

The editor's draft, the working draft and the explainer differ in details (scope field names, algorithm list syntax, extra headers such as `Secure-Session-Skipped`), so an implementation would follow the editor's draft and Chrome's behaviour at the time it is built. There is no JavaScript API; the protocol is HTTP headers only ([explainer](https://github.com/w3c/webappsec-dbsc), "Future possibility"). Registration and refresh need HTTPS, or localhost for testing ([explainer](https://github.com/w3c/webappsec-dbsc); [Chrome guide](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)).

**Protects against.**
- Threat 1, where a session is registered: the profile copy holds the short-lived access cookie and no refresh cookie (see the changes below), and the key stays in the TPM. The copier has the access cookie for its remaining lifetime, at most 15 minutes, and cannot refresh. The editor's draft ([§2.1](https://w3c.github.io/webappsec-dbsc/)) and the explainer's non-goals state the limit: malware that stays resident can use the TPM key as a signing oracle and use each fresh cookie while it runs; the Chrome guide adds that malware present at registration may be able to extract the key. DBSC turns a stolen session into one that lasts only while the malware is present.
- Threat 2: the same as threat 1.
- Threat 3: nothing new. Script in the page acts through the page, as today.
- Threat 4: an extension can read each fresh access cookie while it is installed; it is resident by definition.
- Threat 5: the explainer lists network interception and leaked request logs as a secondary consideration. Little is added over TLS.

**Coverage.**
- Chrome Platform Status ([feature 5140168270413824](https://chromestatus.com/feature/5140168270413824), read through its API) lists shipping on desktop from Chrome 145, with rollout stages for Windows at 145 and macOS at 147. Google's Workspace help states Chrome 146 or later for Windows ([Workspace admin help](https://knowledge.workspace.google.com/admin/security/prevent-cookie-theft-with-session-binding)); Google's April blog said macOS would follow in an upcoming release. I found no Google announcement that macOS has reached all users; the rollout stage is the only evidence.
- Hardware: a TPM on Windows; devices without one do not register and keep ordinary cookies ([Chrome guide](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)). The explainer put TPM availability at about 60% of Windows users, growing; the Workspace help says a TPM is standard on most Windows 11 devices.
- Linux, ChromeOS and Android: no statement found. iOS browsers use WebKit.
- Microsoft Edge: Microsoft co-designed the standard ([Google blog](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/)) and ran an [origin trial](https://developer.microsoft.com/microsoft-edge/origin-trials/trials/0c292c9b-58fe-4f23-b066-c3b58911024d) that expired 2025-10-14. I found no statement that Edge ships it; it needs a test.
- Firefox: Mozilla's position is negative ([mozilla/standards-positions#912](https://github.com/mozilla/standards-positions/issues/912); Chrome Platform Status shows "Negative").
- Safari: no position; WebKit flagged usability concerns, including restoring from a device backup ([WebKit/standards-positions#281](https://github.com/WebKit/standards-positions/issues/281)).
- Browsers without DBSC ignore the registration header, so the site must work without it, which it does here: those browsers keep the refresh cookie and rotation.

Whether Chrome 146 enables DBSC for every site, or only during a rollout, is not stated in the pages read. The intent-to-ship and Chrome Platform Status shipping stage indicate it is available to all sites. The prototype step below confirms it.

**Server changes.**
- A table such as `device_sessions`: session identifier (random), `user_id`, `token_version` at registration, the public key (JWK, ES256), `created_at`, `expires_at`, `ended_at`, and the outstanding challenge with its expiry. Not org-scoped: it sits with `refresh_tokens` among the tables read through the bypass helpers (PLAN.md §6.2, tables without RLS), with a retention rule.
- Registration: a response after full sign-in sends `Secure-Session-Registration` with a single-use challenge. Whether Chrome acts on the header on the 302 that ends a provider sign-in is not established; sending it on the next `/auth/me` response for a session that is not yet registered covers every sign-in path, including MFA and SSO, without touching each one. The registration endpoint verifies the JWT (ES256 through golang-jwt, the challenge as `jti`), identifies the user from the request's cookies, stores the row, answers the session JSON naming `access_token`, and ends the refresh-token chain the way logout does (marks the token used with itself as replacement) and clears the `refresh_token` cookie.
- Ending the refresh chain at registration is what makes the binding worth anything. Chrome's guide describes an alternative pattern that keeps a second long-lived cookie as a fallback; with it, a profile copy holds a usable long-lived credential again, so it must not be used.
- Refresh endpoint: on a request with `Sec-Secure-Session-Id`, answer 403 with a fresh challenge, or verify the signed challenge; then check that the session is live, the user is enabled and `token_version` matches (the same checks as `/auth/refresh`), set a new access cookie, and send the next challenge. Single-use challenges stop replay of a recorded proof.
- Logout ends the session row and clears cookies. A `token_version` increment (password change, admin MFA or password reset, detected refresh-token reuse) ends every DBSC session of the user at its next refresh. Disabling a user does the same.
- `RequireAuthenticated` and API keys are unchanged. The access token's lifetime may be shortened for bound sessions (a decision below).

**SPA changes.** Almost none. The browser refreshes the bound cookie itself and holds requests while it does. When it cannot (session ended, key unavailable), the request arrives without a cookie and gets 401; the existing middleware calls `/auth/refresh`, which has no refresh cookie, answers 401, and the user is sent to sign in, which is the right outcome.

**Interaction with what exists.** Browsers without a registered session behave exactly as today: rotation, grace window, cross-tab lock. For a registered session there is no refresh token, so rotation, reuse detection, the grace window and the cross-tab lock do not apply; the browser serializes refreshes of a session itself and holds requests meanwhile. API keys are unaffected. MFA and SSO complete as today; registration follows the first full session.

**New dependencies.** None. golang-jwt verifies ES256 (and RS256 if accepted); JWK parsing uses the standard library, as in refresh-only DPoP.

**Size and risk.** About one PR the size of scarson/CVErt-Ops#298. Risks:
- The specification is a working draft whose details still change between drafts; Chrome's behaviour is the reference, and the code may need changes as it moves.
- Only Chrome on Windows (and macOS as it rolls out) exercises it. Automated tests can drive the protocol with a software key in Go, but end-to-end proof needs real Chrome on a machine with a TPM, by hand.
- A fault in the refresh endpoint signs out every registered Chrome user each access-token lifetime. Sessions on other browsers are unaffected.
- WebKit's concern applies here too: a browser restored from backup to new hardware has no key, so the user signs in again.

## Recommendation

Do not build DPoP, in either form. The threat that matters most, a copy of the browser profile, is the one a browser-held software key cannot stop: the key is in the profile in plain text (tested above). What refresh-only DPoP does stop, a copy of the cookies without the site's storage, is the narrower case, and the price is a #298-sized change with a new verification path and new ways to lose a session. Full DPoP doubles that for at most 15 minutes more of the same narrow case.

Build DBSC when Sam wants device binding. It is the only option that answers the profile copy, it costs about one #298-sized PR, it needs no SPA work, and every browser that does not support it keeps today's behaviour. Its limits are coverage (Chrome on Windows with a TPM now, macOS rolling out, nothing from Firefox or Safari) and a moving draft.

Until then, rotation only is defensible: it meets RFC 9700 §2.2.2, and the cross-tab lock plus the shorter grace window reduce the window a copier can hide in.

Before writing the DBSC implementation plan, run a one-day prototype against Chrome 158 on this Windows host, to settle the points the documents leave open: whether DBSC is active for any site without enrolment; whether Chrome acts on the registration header on a 302; the exact header and JSON syntax Chrome accepts now; whether Edge registers; and how Chrome behaves when the server ends a session.

## Decisions for Sam

| Decision | Recommendation | Why it is Sam's |
|---|---|---|
| Which option, if any, to build | DBSC, at a time Sam chooses; no DPoP | Scope and priority |
| When a browser registers a DBSC session, end its refresh-token chain and clear the refresh cookie | Yes | Required for the binding to protect anything; the cost is that a failed DBSC refresh (TPM fault, Chrome bug) signs the user out instead of falling back |
| Access-cookie lifetime for DBSC sessions | Shorten to 10 minutes (Chrome's examples use 600 seconds) | It is the window a profile copier keeps; shorter means more refresh traffic |
| Maximum DBSC session lifetime | 7 days from sign-in, matching the refresh token | A sliding lifetime would keep a bound session alive indefinitely while the device is used |
| Wait for a second browser or a more stable draft before building | Do not wait for a second browser; build after the prototype confirms Chrome's current syntax | Firefox is negative and Safari silent, so waiting may mean never; the draft risk is maintenance, not security |
| If DPoP is chosen anyway: refresh-only or full | Refresh-only | Full doubles the work for at most 15 minutes of added protection against cookie-only theft |
