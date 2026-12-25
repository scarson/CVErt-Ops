# One SSO callback address per organization

> **Date:** 2026-12-25
> **Branch:** `claude/sso-callback`

## What was built

| Feature | Files | Description |
|---|---|---|
| Callback addresses | `internal/api/oauth_oidc.go`, `sso_link.go`, `server.go`, `request_id.go` | `/auth/oidc/{org_id}/callback` and `/auth/oidc/{org_id}/link-callback`. A callback loads the connection of the org in its address and finishes only a flow started for that connection and its issuer |
| Purpose of a state | `internal/api/oauth_helpers.go`, `oauth_github.go`, `oauth_google.go` | `newSignInState` appends what the state is for; `takeSignInState` compares it. `signInFlowCookie` sends `oauth_state` and `oidc_nonce` to one callback only |
| Issuer of the answer | `internal/api/oauth_oidc.go`, `oauth_google.go` | `checkAnswerIssuer` compares each `iss` with the connection's issuer (RFC 9207). The provider's metadata decides whether it must be there (`answerMetadata`). The Google sign-in applies the same check with Google's metadata |
| Long addresses | `web/src/components/CopyField.vue` | A read-only value is shown whole, over as many lines as it needs |
| Members and links | `internal/store/queries/sso.sql`, `sso.go`, `org.go` | `GetUserBySSOIdentity` finds active members of the org only. `LinkSSOIdentity` locks the membership. `RemoveOrgMember` and `DeleteSSOConnection` remove links in their transaction |
| Settings and guides | `web/src/components/identity/SSOConnectionForm.vue`, `docs/deployment/production.md`, `upgrading.md`, PLAN.md §7.2 | The org's two addresses, before a connection exists too, and what an upgrade needs at the provider |

## Key implementation decisions

- **The address names the org, not the connection.** The org ID exists before the connection and outlives it. An org has at most one connection (`UNIQUE (org_id)`), so the address still leads to one.
- **The state carries the connection and a hash of the issuer.** The callback computes both again from the connection as it is then. Nothing is stored for a started sign-in.
- **A state that is not the cookie's leaves the cookie.** Two starts with one provider share the cookie, and the last one counts. The answer to the earlier one must not end the later one.
- **`iss` is checked in `oidcExchangeCode`,** which sign-in and linking share, before a missing code is reported as the provider's refusal. Metadata that holds something other than a boolean stops the callback as a configuration error.
- **Suspending an org does not stop sign-ins through its connection,** as it does not stop other sign-ins (`dev/plans/2026-12-13-org-suspension-design.md`). Linking stays refused there.
- **Lock order:** membership, then connection, then identities, in the link and in the removal. The removal looks the connection up after it deleted the membership, so a connection created meanwhile is found too.
- **One answer for a sign-in that was not started.** `oidcVerifyCallback` checks the state before it says anything about the connection, so a callback opened without a started sign-in answers the same for every org ID. Only the browser that started a sign-in reads that the connection is disabled since.
- **No migration for stored links.** `upgrading.md` has one statement that removes links without a membership. It removes nothing when it can see no connection, as for a schema owner without `app.bypass_rls`.
- **SCIM identities (`scim:`) are not links.** No removal here touches them.

## Gotchas discovered

- **go-oidc and x/oauth2 do not check `iss` in the answer,** up to go-oidc v3.22 and x/oauth2 v0.38. `Provider.Claims` reads the metadata member.
- **`middleware_malformed_query.go` refuses a query that cannot be decoded** before any handler, so `r.URL.Query()` drops nothing in a callback.
- **Google returns `iss` in every answer,** error or not, with the value `https://accounts.google.com` ([OpenID Connect reference](https://developers.google.com/identity/openid-connect/reference)). `accounts.google.com` without a scheme occurs only in ID tokens.
- **`sso_connections` and `org_members` force row-level security,** so a query by a schema owner that is not a superuser sees no rows until it sets `app.bypass_rls`.
- **`field-sizing: content` is in every current browser engine** (Chrome 123, Safari 26.2, Firefox 152). An older browser shows three lines and scrolls.
- **Test users of an SSO sign-in must be members of the connection's org.**
- **The sign-in routes allow 10 requests a minute from one address,** so a test that follows several flows ends in 429 unless it replaces the limiter.

## Quality checks

- **Go:** build, vet and golangci-lint of `internal/api`, `internal/store` and `internal/testutil` pass; so do the related tests of both packages and the guards of the OpenAPI document, the key scopes and the generated client
- **Web:** all unit tests, lint, type-check and build pass
- **Deliberate breaks:** 41, of which 40 are caught by a test. The other one, an ignored error of the delete of links, changes nothing: Postgres refuses to commit the failed transaction
- **Keycloak 26.4:** two orgs with a realm each, and then both with one realm and one client, in Chrome: linking, sign-ins side by side, answers taken to the other org's address, another `iss` or none, another flow's code, org IDs in other forms, a membership that ends and an issuer that changes during a sign-in
- **Load:** links, sign-ins, removals, joins, deactivations, role and SCIM group changes, issuer changes and deletes of the connection against one org for a minute: no deadlock and no other error. That a link cannot outlive the membership is shown by the tests that hold one transaction open, not by this run
- **Browser:** the settings page, a link, sign-ins of two orgs side by side, a refused answer, a connection made again and a removed member, in Chrome against the server, a database and a mock provider that accepts registered addresses only, at 1280 and 375 px
