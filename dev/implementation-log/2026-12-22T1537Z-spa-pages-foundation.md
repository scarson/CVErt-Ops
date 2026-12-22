# SPA admin pages: foundation

> **Date:** 2026-12-22
> **Commits:** `cda113cd`..`3182b2f0` on `claude/spa-pages-foundation`
> **Plan:** `dev/plans/2026-12-22-spa-admin-pages-plan.md`, section 3 (F1 to F10)

## What was built

| Feature | Files | Description |
|---|---|---|
| Name conflicts and lengths | `internal/api/{alert_rules,channels,reports,saved_searches,contract}.go` | A name in use answers 409 on PATCH too, and a name over 255 characters 422 at `body.name`, where both were a 500. DSL warnings are no longer listed among a 422's errors. |
| Fields for the pages | `internal/api/{channels,deliveries,saved_searches,scim_admin,reports}.go`, `internal/store/queries` | `has_secondary_secret`, `is_creator`, no `rule_id` on a digest delivery, enums for fixed values |
| SSO, channel test, binding | `internal/api/{sso,alert_rules,openapi_spec}.go` | An issuer that moves to another scheme, host or port needs the client secret again; a blank secret is refused; the channel test's 502 body is in the spec; binding to an unknown or another org's rule answers 404 |
| Rule vocabulary | `internal/alert/dsl/cmd/uivocabulary` | Generates `web/src/lib/alertRules/vocabulary.gen.ts` from the field registry |
| Loading and states | `web/src/composables/{useOrgResource,useOrgRole}.ts`, `web/src/components/PageState.vue`, `web/src/lib/api/problems.ts` | One way to load org data, classify the outcome and show it |
| Shared components | `web/src/components/{ConfirmDialog,OneTimeSecretDialog,CopyField,PagerButtons,ChannelBindings}.vue`, `components/ui/{native-select,textarea}` | Used by at least two of the page slices |
| Areas | `web/src/router/areas`, `web/src/components/AppSidebar.vue` | Each group of pages adds its sidebar entries in its own file |

## Key implementation decisions

- **`useOrgRole` wraps `hasRole` of `lib/roles.ts`**: there is no `roleAtLeast`, which would be a second name for it.
- **`PageState` has an optional `stale` prop**: it shows the "may be out of date" line of design section 4, which each page would otherwise repeat.
- **A 500 shows the page's fallback text**: the server's detail is always "internal error". Other failures show the server's detail.
- **A form for a missing record goes beside `PageState`, not in its `notFound` slot**: the slot is in the live region, where typing would be announced.
- **`ConfirmDialog` ignores the result of an action whose dialog the page has closed**, for example on an org switch, and emits `done` before `update:open`, so the page still knows its target.
- **`ChannelBindings` keeps its state per loaded row**: a failed change to one record cannot alter the rows of the next.
- **The router does not read the areas yet**: that edit and the focus rule of `titleGuard` wait for the sign-in view fixes, which change the same file.

## Gotchas discovered

- **`openapi-fetch` leaves `error` undefined for a failure with an empty body**, so `useOrgResource` tests `response.ok`.
- **A browser takes focus from a checkbox that becomes disabled**; jsdom does not. `ChannelBindings` puts it back.
- **A label is inline**, so Tailwind's `space-y` margins do not separate it from its input without `block`.

## Quality checks

- **go build, go vet, golangci-lint (`internal/api`, `internal/alert`, `internal/store`):** clean
- **Go tests, in full before the later merges of dev:** `internal/api`, `internal/store`, `internal/alert/...`, `cmd/cvert`, `internal/mcpserver` passed. The whole suites on the final head are left to CI.
- **Frontend:** 959 tests in 65 files passed; lint, type-check and build clean
- **Screenshots:** `/watchlists` and `/cves` as viewer and owner at 1280 and 375 px are byte for byte those of dev
