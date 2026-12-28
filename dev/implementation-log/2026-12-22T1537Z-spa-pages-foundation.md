# SPA admin pages: foundation

> **Date:** 2026-12-22
> **Commits:** `cda113cd`..`2d68ae69` on `claude/spa-pages-foundation`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 3 (F1 to F10)

## What was built

| Feature | Files | Description |
|---|---|---|
| Name conflicts and lengths | `internal/api/{alert_rules,channels,reports,saved_searches,watchlists,contract}.go` | A name in use answers 409 on PATCH too, and a name over 255 characters 422 at `body.name`, where both were a 500. A name of only spaces is refused everywhere, and `nl_query` is limited in characters. DSL warnings are no longer listed among a 422's errors. |
| Fields for the pages | `internal/api/{channels,deliveries,saved_searches,scim_admin,reports}.go`, `internal/store/queries` | `has_secondary_secret`, `is_creator`, no `rule_id` on a digest delivery, enums for fixed values |
| SSO, channel test, binding | `internal/api/{sso,alert_rules,openapi_spec}.go` | An issuer that moves to another scheme, host or port needs the client secret again; a blank secret is refused; the channel test's 502 body is in the spec; binding to an unknown or another org's rule answers 404 |
| SSO connection edits | `internal/store/sso.go`, `internal/api/sso.go` | `UpdateSSOConnection` applies the caller's edit to the locked row, so two PATCHes at once keep each other's fields |
| Rule vocabulary | `internal/alert/dsl/cmd/uivocabulary` | Generates `web/src/lib/alertRules/vocabulary.gen.ts` from the field registry |
| Loading and states | `web/src/composables/{useOrgResource,useOrgRole}.ts`, `web/src/components/PageState.vue`, `web/src/lib/api/problems.ts` | One way to load org data, classify the outcome and show it |
| Shared components | `web/src/components/{ConfirmDialog,OneTimeSecretDialog,CopyField,PagerButtons,ChannelBindings}.vue`, `components/ui/{native-select,textarea}` | Used by at least two of the page slices |
| Areas | `web/src/router/{index.ts,areas}`, `web/src/components/AppSidebar.vue` | Each group of pages adds its routes and sidebar entries in its own file |

## Key implementation decisions

- **`useOrgRole` wraps `hasRole` of `lib/roles.ts`**: there is no `roleAtLeast`, which would be a second name for it.
- **`PageState` has an optional `stale` prop**: it shows the "may be out of date" line of design section 4, which each page would otherwise repeat.
- **A 500 shows the page's fallback text**: the server's detail is always "internal error". Other failures show the server's detail.
- **A form for a missing record goes beside `PageState`, not in its `notFound` slot**: the slot is in the live region, where typing would be announced.
- **`ConfirmDialog` ignores the result of an action whose dialog the page has closed**, for example on an org switch, and emits `done` before `update:open`, so the page still knows its target.
- **`ChannelBindings` keeps its state per loaded row**: a failed change to one record cannot alter the rows of the next.
- **The check that an SSO secret stays with its host reads the locked row**: checked against an earlier read, a PATCH could store its issuer beside a secret saved meanwhile for another host.
- **`useOrgResource` accepts a `load` that returns null**, so that a view for new and existing records gets the role, suspension and org switch rules from one place.
- **`OneTimeSecretDialog` returns focus to the last control used outside a dialog**: it usually opens as a confirmation closes, whose button is gone by then.

## Gotchas discovered

- **`openapi-fetch` leaves `error` undefined for a failure with an empty body**, so `useOrgResource` tests `response.ok`.
- **A browser takes focus from a control that becomes disabled, and from an open dialog Tab does not bring it back**. `lib/focus.ts` does. jsdom leaves focus there and ignores `blur()` on a disabled control, so a test that relies on either passes without the code: use `loseFocus()` of `__tests__/dom.ts`.
- **A label is inline**, so Tailwind's `space-y` margins do not separate it from its input without `block`.

## Quality checks

- **go build, go vet, golangci-lint (`internal/api`, `internal/alert`, `internal/store`):** clean
- **Go tests:** the affected tests, the spec guards and the generator tests passed; the whole suites are CI's
- **Frontend:** 1110 tests in 74 files passed; lint, type-check and build clean
- **Chromium:** a scratch channel page (rotate, one-time secret, bindings, pager) driven by keyboard at 1280 and 375 px, with an invented API
- **Screenshots:** `/watchlists` and `/cves` as viewer and owner at 1280 and 375 px are byte for byte those of dev
