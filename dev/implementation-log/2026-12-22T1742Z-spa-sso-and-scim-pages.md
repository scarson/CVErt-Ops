# SSO and SCIM settings pages in the SPA

> **Date:** 2026-12-22
> **Commits:** `011fff2f`, `b853a274`, `fc82d2d5`, `4b2b539e`; review fixes `c07c7c12` to `2491bda9`, on `claude/spa-sso-scim`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 9

## What was built

| Feature | Files (under `web/src/`) | Description |
|---|---|---|
| Endpoint addresses | `lib/identityUrls.ts` | Redirect URIs, member addresses and SCIM base URL, built from the page's origin |
| Saving a form | `composables/useFormSave.ts` | One request at a time, messages by field, a summary or an outcome, and focus kept |
| Page notices | `composables/usePageNotice.ts` | A line under the heading after an action on the whole page, with focus on the heading |
| `/settings/sso` (owner) | `views/identity/SSOSettingsView.vue`, `components/identity/SSO*.vue` | Set up, change and delete the connection; email domains; addresses for members |
| `/settings/scim` (admin reads, owner changes) | `views/identity/SCIMSettingsView.vue`, `components/identity/SCIM*.vue` | Set up, change, delete, rotate the token; map groups to roles and groups |
| Routes and sidebar | `router/areas/identity.ts` | Two routes, two entries under Settings |

## Key implementation decisions

- **The API's answer to a create or save is shown as it is**, without another load. The SCIM token is taken out of the answer before the configuration is kept, so it exists only in the ref its dialog reads.
- **A warning comes before disabling an enabled connection, and before changing its client ID, client secret or scopes.** Each can stop sign-in for members who have no password. The design lists only the deletion.
- **A changed issuer is always confirmed**, also for a disabled connection, and the text says to have every member who linked their account link it again.
- **A 404 on a change, or a 409 on a set-up, loads the page again and says so.** The settings were deleted or created elsewhere, or an answer was lost. After a set-up whose answer was lost, the SCIM page says to rotate the token.
- **The token is dropped by a watcher of the active organization**, not in `onOrgChange` of `useOrgResource`, which does not run on sign-out.
- **A group's name opens its mapping**, like the names in the app's other tables, so it is in view at 375 px.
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

- **Frontend:** lint, type-check and build pass; 1593 unit tests in 84 files pass
- **Mutations:** two rounds of 16 deliberate faults; the tests caught 14 and 13, and added assertions catch the others
- **Chromium, with a stubbed API:** 32 states at 1280 or 375 px, in dark and light mode; no horizontal overflow of the page, focus checked after every dialog, every text at a contrast of at least 4.5:1 (3:1 for large text)
- **Real server** with its own Postgres and an invented OpenID provider on localhost: set-up, linking, sign-in, domains, SCIM users and groups, role mapping, token rotation, deletion, issuer changes, the free tier and a suspended organization
- **Security review checklist**, before the review fixes: no finding
