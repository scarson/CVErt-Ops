# SSO identity links, access token revocation and site admin rights

> **Date:** 2026-12-25
> **Branch:** `claude/account-session-checks`

## What was built

| Feature | Files | Description |
|---|---|---|
| Confirmed identity link | `internal/api/sso_link.go`, `internal/auth/sso_link_token.go`, `oauth_oidc.go` | `GET /orgs/{org_id}/sso/link` describes the connection and the caller's links. `POST` starts a link with the issuer the member was shown and the step-up check. A signed cookie, valid 5 minutes, binds the callback to the user, the session, the connection and the issuer |
| Link page | `web/src/views/identity/SSOLinkView.vue`, `components/account/SignInAgain.vue`, `lib/identityUrls.ts` | `/orgs/{org_id}/sso/link` in the app names the organization and the issuer, says who then can sign in as the member, and shows how the link ended. The SSO settings give this address to members |
| Access token version | `internal/store/queries/auth.sql`, `internal/api/middleware_auth.go`, `auth_mfa.go` | `GetUserAuthStatus` returns `token_version`, and `accessTokenOfEnabledUser` serves `RequireAuthenticated` and the endpoints that read the cookie themselves |
| Site admin rights of a request | `internal/api/middleware_site_admin.go`, `admin_mfa.go` | `hasSiteAdminRights` is the one check: a site admin's session has the rights, an API key has the role it was given |

## Key implementation decisions

- **A link finishes once without a table.** The callback removes the cookie on every answer, and the provider accepts its code once. The token names the user and the session, so a copy of the cookie serves nobody else.
- **The step-up check is `reauthenticate`, shared with adding an MFA method.** An account without a password needs a sign-in at most 10 minutes ago. Someone who signs in at an address outside the app opens the page again afterwards, as the page says.
- **The start names the issuer.** When the owner changed the provider after the member read the page, the answer is 409 and the page shows the current one.
- **What goes wrong after the callback knows its link leads back to the page** (`outcome=session|taken|changed`). An error before that, or at the provider, is an HTML page with a link to the account page: `ssoLinkErrorPage` and `signInErrorPage` share `browserErrorPage`. The page shows "linked" only when the server lists a link, because anyone can write the parameter into an address.
- **A forced password reset is answered before the version check.** The reset also raises `token_version`; the 403 `password-change-required` is what tells the web app to send the user to sign in and set a password.
- **An API key can neither read nor start a link.** The step-up check needs a browser session.

## Gotchas discovered

- **Disabling an account also raises `token_version`.** A test of the `enabled` check must use a token issued at the version after the disabling, or the version check answers for it.
- **Session IDs belong to one user, except the zero ID** of a token that names no session. The callback therefore compares the user too.
- **Mocks of `openapi-fetch` answers in web tests come from `ok()`** (`web/src/__tests__/fixtures.ts`). An object literal can stop passing the type check when the OpenAPI document gains an operation.

## Quality checks

- **Go:** build, vet and golangci-lint of `internal/api`, `internal/auth` and `internal/store` pass; the related tests of `internal/api` and the guards of the OpenAPI document, the key scopes and the generated client pass
- **Web:** all unit tests, lint, type-check and build pass
- **Deliberate breaks:** 30, each caught by a test
- **Browser:** the whole flow against the server, a database and a mock provider at 1280 and 390 px, in both themes
