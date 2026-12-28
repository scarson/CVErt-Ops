# SSO issuer URL: guarded outbound requests

Commit 13 on the DBSC branch. It fixes a server-side request forgery that predates the branch and was found during the DBSC review: `dev/deferred-features.md` §17, "SSO Issuer URL: Unguarded Outbound Requests".

## The problem

An org owner (enterprise tier) sets an SSO connection's `issuer_url`, which was checked only for being non-empty. `getOIDCProvider` ran OIDC discovery against it with Go's default HTTP client: no SSRF guard, redirects followed, no timeout. Key fetches and the token exchange then went wherever the discovery document pointed. Anyone could trigger discovery through `GET /api/v1/auth/oidc/{id}/login`. The provider cache had no bound.

## What was built

- **Operator settings `SSO_PRIVATE_HOSTS`, `SSO_PRIVATE_CIDRS`, `SSO_PRIVATE_PORTS`.** They work like `WEBHOOK_PRIVATE_*`: they name identity providers on private networks that the operator allows, and the networks and extra ports those hosts may use. One parser in `internal/notify` serves both sets of settings and names the right ones in its errors; webhook messages are unchanged. Startup fails on an invalid setting. Documented in `.env.example`, `docker/compose.prod.yml`, PLAN.md §7.2 ("SSO outbound requests") and §11.3.
- **Issuer validation on create and update** (`validateIssuerURL`, `internal/api/sso.go`). An absolute `https` URL with a host, no user information and no fragment. Plain `http`, `localhost`, `.local`, `.internal`, and loopback, private, link-local or unspecified IP literals are allowed only for an operator-listed host. A refusal is a 422 on `body.issuer_url`. The host check is shared with `validateWebhookURL` (`isInternalHost`, `internal/api/channels.go`).
- **One guarded client for every SSO request.** `NewServer` builds `ssoClient` with `notify.BuildSafeClient` (safeurl, redirects off, 10 s timeout) and wraps its transport with `notify.LimitResponseBody` at 1 MiB. `ssoContext` passes it to discovery, the code exchange and token verification. go-oidc v3.18.0 keeps only the client from the discovery context, and builds its key set from `context.Background()`, so later key fetches use the guarded client and are not tied to the request that ran discovery. `getOIDCProvider` refuses to run with a nil client, because go-oidc would fall back to `http.DefaultClient`.
- **Response size cap.** `LimitResponseBody` passes up to the limit and then fails the read with `ErrResponseTooLarge` if any byte remains, so an oversized document fails rather than being cut short. go-oidc reads discovery and keys with `io.ReadAll`, so both hit the error. The code exchange reads through oauth2's own `io.LimitReader` at 1 MiB, which stops at its limit without asking for another byte, so for the token response the cap bounds the size but does not report the excess.
- **Bounded provider cache.** `oidcProviderCache` (mutex and map) holds at most 1000 providers. A full cache evicts one arbitrary entry before adding. An update that changes a connection's issuer evicts the old one, and a delete evicts the connection's issuer.
- **Renames in `internal/notify`.** `webhookClientTimeout` is `outboundClientTimeout`, because it bounds SSO requests too.
- **Docs.** AUTH-37 in `dev/implementation-pitfalls.md` (total 181): an org-configured identity provider URL, and every URL its discovery document names, is an SSRF target. `dev/deferred-features.md` §17 is marked fixed. The research note on browser test providers says a browser suite lists its provider through `SSO_PRIVATE_*`.

## Limitations

- The SSO client does not follow redirects, so an issuer whose discovery document redirects fails discovery. Entra ID, Okta, Google and Keycloak do not redirect it.
- No test, for SSO or for webhooks, shows a private address refused on an allowed port, because tests cannot listen on 80 or 443. The SSO tests' refusals are port refusals; safeurl's own private-network check covers the rest. `dev/testing-pitfalls.md` §11 asks for a DNS-rebinding case, which does not exist for either.
- A query string in `issuer_url` is not refused, though OIDC Discovery forbids one.

## Tests

- `internal/api/sso_issuer_test.go`: validation table tests; create and update refusals (nothing stored, the stored issuer unchanged); an operator-listed private issuer accepted; sign-in start against an unlisted private issuer stored directly through the store (no request reaches the listener); a token endpoint and a key URL on unlisted addresses refused at the callback (no request reaches them); the response cap; the cache bound.
- `internal/notify/client_test.go`: the SSO and webhook parse errors name their settings; `LimitResponseBody` within and over the limit.
- `TestNewServer_InvalidSSOPrivateDestinations`; `TestProductionRenderCarriesOperatorSettings` covers the compose pass-through.
- Existing OIDC tests list the mock as an operator private host in `newOIDCTestServer`; no assertion changed. The two cache eviction tests in `sso_test.go` call the new cache type's methods.
- Each new test was seen failing before its fix, except the accept test, the settings-error tests and the compose test.

## Checks

- A read-only spec review found one important gap (unbounded response bodies, while the docs said SSO is treated like a webhook call) and eight minor points. All were fixed; the DNS-rebinding test gap is listed above.
- `go test ./internal/api -count=1 -timeout=600s` ok (116 s); `internal/notify`, `internal/config` and `cmd/...` ok; `go test ./docker -run TestProductionRenderCarriesOperatorSettings` ok; `golangci-lint run --allow-parallel-runners ./...` 0 issues; `go build ./...` and `go vet` on the changed packages clean.
- No OpenAPI change: the SSO operations already declare 422.
