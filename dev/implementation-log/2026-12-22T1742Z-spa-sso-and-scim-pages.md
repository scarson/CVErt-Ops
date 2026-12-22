# SSO and SCIM settings pages in the SPA

> **Date:** 2026-12-22
> **Commits:** `011fff2f`, `b853a274`, `fc82d2d5`, `4b2b539e` on `claude/spa-sso-scim`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 9

## What was built

| Feature | Files (under `web/src/`) | Description |
|---|---|---|
| Endpoint addresses | `lib/identityUrls.ts` | Redirect URIs, member addresses and SCIM base URL, built from the page's origin |
| Saving a form | `composables/useFormSave.ts` | One request at a time, messages by field, a summary or an outcome, and focus kept |
| `/settings/sso` (owner) | `views/identity/SSOSettingsView.vue`, `components/identity/SSO*.vue` | Set up, change and delete the connection; email domains; addresses for members |
| `/settings/scim` (admin reads, owner changes) | `views/identity/SCIMSettingsView.vue`, `components/identity/SCIM*.vue` | Set up, change, delete, rotate the token; map groups to roles and groups |
| Routes and sidebar | `router/areas/identity.ts` | Two routes, two entries under Settings |

## Key implementation decisions

- **The API's answer to a create or save is shown as it is**, without another load. The SCIM token is taken out of the answer before the configuration is kept, so it exists only in the ref its dialog reads.
- **A warning comes before disabling an enabled connection, and before changing its issuer, client ID or client secret.** Each can stop sign-in for members who have no password. The design lists only the deletion.
- **Scopes without `openid` are refused only when the connection is enabled or the scopes changed**, so a connection stored without it can still be disabled.
- **The form does not refuse an `http` issuer**, because the server can allow one (`SSO_PRIVATE_HOSTS`).
- **The mapping dialog works when the organization's groups cannot be loaded**: the role can still be changed. A mapping to a deleted group shows as "Unknown group" and stays unless it is changed.
- **An admin who changes a group's role is told that their own role can change.**

## Gotchas

- **A `ConfirmDialog` inside another dialog's content loses keyboard focus when both close**: the inner one gives focus back to a button of the outer one, which is then removed, and focus falls to `<body>`. `SCIMMappingDialog` puts the two beside each other.
- **A synthetic `click()` does not focus a button.** A test of returned focus must call `focus()` on the opener first, or it fails with correct code.
- **The display prefix of a SCIM token is always `cvert_sc`**, because the server takes the first 8 characters of a token that starts with `cvert_scim_`. It does not tell two tokens apart.
- **An account that SCIM creates cannot sign in**: it has no password, password reset skips it, and an SSO link needs a signed-in session. The page says so.

## Quality checks

- **Frontend:** lint, type-check and build pass; 1217 unit tests in 78 files pass
- **Mutations:** 16 deliberate faults in the two pages; the tests caught 14, and 2 added assertions catch the others
- **Chromium, at 1280 and 375 px, with a stubbed API:** 32 states; no horizontal overflow of the page, focus checked after every dialog
- **Security review of the diff:** no finding
