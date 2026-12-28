# OIDC Test Providers for Browser End-to-End Tests

**Date:** 2026-12-14
**Context:** the DBSC implementation's browser verification, Task 14 of `dev/plans/2026-12-13-dbsc-implementation-plan.md`. Its results are in `dev/plans/2026-12-13-dbsc-prototype-results.md`, section "Implementation verification, 2026-12-14".

## Summary

The Go tests already cover the server side of OIDC sign-in. `internal/testutil/mock_oidc.go` is an in-process mock provider that serves discovery, JWKS and a token endpoint and signs RSA ID tokens. `internal/api/oauth_oidc_test.go`, `provider_sign_in_test.go` and `browser_session_test.go` use it. It has no `/authorize` endpoint and no login page, because Go tests call the callback directly.

What Go tests cannot show is what the browser does. With DBSC, Chrome decides when to refresh a bound session, which requests it holds for a refresh, and which cookies a provider callback carries. The DBSC verification run had to record the provider callback "not observed" at first, because it had no provider it was allowed to sign in to (results Q9 leaves the callback's behaviour open). For a one-time observation, a throwaway provider in the scratchpad is enough. A standing browser end-to-end suite for authentication would need a real test provider. This note records the options for that suite.

No suite is planned. `dev/deferred-features.md` §16 tracks it.

## What a browser test provider must do

- **Produce both callback shapes:**
  - an uninterrupted redirect chain, where the provider redirects back at once;
  - a navigation from the provider's own page, where the user clicks through a login or consent page.

  Chrome may treat these differently, and results Q9 leaves both open.
- **Sit on a host that is cross-site from the app.** A provider on `localhost` with a different port is same-site with `https://localhost:5173`, because ports do not count for "site". The callback would then report `Sec-Fetch-Site: same-site`, which is not what a real provider produces. `127.0.0.1` is a different site from `localhost`, and the development certificate from `scripts/dev-tls-cert.sh` covers both names.
- **Have one issuer URL that both the browser and the backend reach.** The backend fetches discovery and the token endpoint, and the browser navigates to the authorization endpoint, both under the same issuer. Testcontainers assigns random host ports, so the issuer must be configured after the port is known, or a port must be reserved.
- **Be accepted by the backend.** On 2026-12-14, `getOIDCProvider` (`internal/api/oauth_oidc.go`) fetched any issuer URL with Go's default HTTP client, so a loopback issuer at `http://127.0.0.1` worked with no setting at all. The DBSC verification run used exactly that. This acceptance is a server-side request forgery path, because an org owner could point the server at any internal address. `dev/deferred-features.md` §17 ("SSO Issuer URL: Unguarded Outbound Requests") records the fix: the issuer URL is validated, and SSO requests go through the outbound URL guard the webhooks already use (`doyensec/safeurl`). A browser suite allows its loopback provider through the operator settings that fix added, not a test-only switch: it lists the provider's host, network and port in `SSO_PRIVATE_HOSTS`, `SSO_PRIVATE_CIDRS` and `SSO_PRIVATE_PORTS`, as the Go tests do for their mock provider.
- **Stay out of the default `go test ./...` run.** It is one more container on a Docker host that is already under load. On the Windows development host, Docker Desktop has repeatedly started answering every request with HTTP 500 while several testcontainers suites ran. A build tag or a separate job keeps it out.

## Candidates

### navikt/mock-oauth2-server (best fit)

- **What it is:** a mock OAuth2 and OIDC server built for tests, by NAV (the Norwegian Labour and Welfare Administration). It is a Kotlin library on the JVM, which also runs standalone on Netty. MIT licence.
- **Image:** `ghcr.io/navikt/mock-oauth2-server:<version>`, standalone on port 8080. It has a health check at `GET /isalive`.
- **Maintenance:**
  - Sam reported on 2026-12-14 about 1,435 commits, 449 stars and 109 releases, with 8.0.1 the week before. The GitHub releases page agreed: 8.0.1 on 8 December, 8.0.0 on 7 December (with breaking changes), 7.0.2 on 24 November. The page shows no year; the 2026 dates are inferred from its footer.
  - The repository was not archived.
- **Features that fit the requirements:**
  - `interactiveLogin` (JSON_CONFIG) serves a login page, giving the "navigation from the provider's page" shape. It defaults to true when run standalone.
  - With it set to false, the authorization endpoint is described as redirecting with a code directly, giving the "uninterrupted redirect" shape. This was read from a summary of the README, not verified in the text.
  - Issuers are per path segment, with no configuration: `/{issuerId}/.well-known/openid-configuration`, `/{issuerId}/token`.
  - Claims can be set per request: `tokenCallbacks` with `requestMappings` match token-request parameters, including the interactive login's username, and return the claims for that match.
  - TLS is configurable: standalone through `httpServer` with `ssl` in JSON_CONFIG, and the repository has a `docker-compose-ssl.yaml`.
  - It supports PKCE, refresh, client credentials, token exchange, and RS256 or ES256 signing.
- **Not confirmed:**
  - whether a testcontainers module exists (a generic container works in any case);
  - start time;
  - image size.
- **Cost:** a JVM image, larger and slower to start than Dex.

### Dex (`dexidp/dex`)

- **What it is:** an OIDC provider written in Go that federates to "connectors" (LDAP, SAML, GitHub, other OIDC providers). It started at CoreOS, the origin of `coreos/go-oidc`, which this project uses. Argo CD ships it.
- **Image:** `ghcr.io/dexidp/dex`. It is one binary with one YAML file, in-memory or SQLite storage, and starts in seconds.
- **Features that fit the requirements:**
  - `enablePasswordDB` with `staticPasswords` gives local test users.
  - `staticClients` with `redirectURIs` registers the app.
  - The real HTML login page gives the "navigation from the provider's page" shape.
  - `oauth2.skipApprovalScreen` and its `mockCallback` connector (sign-in with no page) give the "uninterrupted redirect" shape.
- **Maintenance:**
  - The latest release confirmed on 2026-12-14 was v2.45.1, from March 2026. A Dependabot bump to it in May 2026 suggests it was still current then, and nothing later was found. Recent commit activity was not checked.
  - It has a security policy (reports to a CNCF maintainers list, GitHub advisories). Past CVEs were fixed, for example CVE-2022-39222.
  - The v2.45 release notes mention two known CVEs, not identified here.
- **Cost:** the issuer is fixed in the YAML, so the random-port problem above applies. Claims are less configurable than navikt's.

### Keycloak

The most complete option, and a heavy JVM image that is slow to start. It does nothing for these tests that the two above do not. Its maintenance status was not checked.

### Authentik, Authelia

Authentik needs Postgres, Redis, a server and a worker, and gives no more control over the redirect shape. Authelia is an authentication portal for a reverse proxy, which is not this use. Neither was evaluated further.

### A provider written in the repository

`internal/testutil/mock_oidc.go` could grow an `/authorize` endpoint with two modes, an immediate redirect and an HTML page with a button. That would avoid a new dependency, but it would leave us maintaining a provider. The DBSC verification run used a throwaway provider of this kind in the scratchpad for its one-time observation.

## Recommendation

For a standing suite, start with navikt/mock-oauth2-server. It is built for tests, is actively released, and configures interactive login, claims and issuers per test without restarts. Before adopting it:
- run `/dependency-check` on the image;
- pin the image by digest;
- confirm the non-interactive redirect behaviour and the start time on this host;
- decide how the backend is allowed to use a loopback issuer in tests without weakening the production outbound-request guard.

## Sources

- https://github.com/navikt/mock-oauth2-server (README and releases, read 2026-12-14)
- https://github.com/dexidp/dex/releases
- https://sourceforge.net/projects/dex.mirror/files/v2.45.1
- https://dependabot.ecosyste.ms/api/v1/packages/docker/dexidp%2Fdex
- https://advisories.gitlab.com/golang/github.com/dexidp/dex/CVE-2022-39222/
