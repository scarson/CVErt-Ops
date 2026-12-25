# What counts as a sign-in provider's identity, and one length limit for names

> **Date:** 2026-12-25
> **Commits:** on `claude/provider-identity`

## What was built

| Feature | Files | Description |
|---|---|---|
| Reading a GitHub account | `internal/api/oauth_github.go`, `internal/api/provider_client.go` | `fetchGitHubAccount` returns an account only from answers with status 200 that hold one JSON value, a positive ID and a login |
| One client for GitHub and Google | `internal/api/provider_client.go`, `internal/api/server.go` | 10-second timeout, 1 MiB per response, no redirects; used for the code exchange, the API, discovery and keys |
| Claims of an ID token | `internal/api/provider_client.go`, `internal/api/oauth_google.go`, `internal/api/oauth_oidc.go` | Names match case-sensitively; `sub` has 1 to 255 characters and is not blank; a Google account also needs an address |
| Address a provider gives | `internal/api/provider_client.go` | At most 254 characters, no control characters; otherwise it counts as none |
| Error page of a sign-in | `internal/api/sign_in_error_page.go` | Middleware on the GitHub, Google and SSO sign-in routes: status and message as before, with a link to the sign-in page |
| Check in the store | `internal/store/provider_identity.go` | `CheckProviderUserID`, applied by every method that links an identity or finds a user by one |
| SCIM values | `internal/api/scim_values.go` | Lengths of `userName`, `displayName` and `externalId`, and a user's `externalId` held to the store's check, all 400 `invalidValue` |
| Names of at most 255 characters | `internal/api/contract.go`, `internal/store/names.go`, the request structs, five web forms | `nameTooLong` for users, organizations, groups, API keys and SSO connections as for the other named resources |

## Key implementation decisions

- **The store checks again.** The handlers refuse first, with a message for the person; the store's check covers a caller that does not.
- **`0` is refused for GitHub alone.** GitHub numbers accounts from 1. Another provider may use `0` as a real ID.
- **The limit counts characters, not bytes,** as `maxLength` in the spec and `char_length` in Postgres do.
- **A provider's name is cut, a person's is refused.** Nobody is at a form to shorten the first.
- **No CHECK constraint on the tables that gain the limit.** The API is the only writer of these names.
- **The error page is middleware, not a call in each handler.** The handlers keep `http.Error`, and every plain-text error of these routes, a later one included, becomes the page.

## Gotchas discovered

- **Claims are decoded with `encoding/json/v2`** (`idTokenClaims`), which matches names exactly and refuses duplicates.
- **`oauth2` cuts a token response at 1 MiB and parses what is left,** and GitHub answers in form encoding, where a cut answer still parses. The client's own limit is one byte lower, so it reports the error first.
- **go-oidc's errors quote the provider's answer,** so `oidcError` cuts them for the log.
- **`oauth2.RetrieveError` prints the token endpoint's whole answer.** `codeExchangeError` keeps the status and the error code for the log.
- **go-oidc keeps the HTTP client of the context given to `NewProvider`** and uses it for key fetches later, so the client must be in that context, not only in the request's.
- **The first user's organization is named after the user,** so the display name's limit alone does not bound the organization's name.

## Quality checks

- **go build ./..., go vet, golangci-lint** on the changed packages: clean
- **Tests:** the new and affected tests of `internal/api` and `internal/store` by name, each with deliberate breaks of the code that they catch; web lint, type-check and unit tests; the whole suites in CI
