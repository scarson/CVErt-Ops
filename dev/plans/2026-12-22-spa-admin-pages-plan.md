# Plan: SPA pages for alert rules, channels, reports, saved searches, SSO and SCIM

Date: 2026-12-22. Author: Claude, for Sam. Status: draft for review. Design: `dev/plans/2026-12-22-spa-admin-pages-design.md` ("the design"). Read the design's sections 2 to 6 and 9 to 11 and your page's part of section 7 before you start; this plan does not repeat the behaviour described there.

Reviewed by its author for use by agents without this context, in five rounds, on 2026-12-22. The rounds corrected, among others: a wrong operation name, the order of `sqlc generate`, polling and validation rates against the org's request allowance, focus loss when the pager sits inside the loading region, live regions around forms, and rules with an empty list (accepted by the API) that the builder would have blocked. File and line references were checked against `dev` at `a1fcaf56`.

## 1. Pull requests and order

| PR | Branch | Content | Starts after |
|---|---|---|---|
| F | `claude/spa-pages-foundation` | API fixes, vocabulary generator, sidebar and routes by area, shared components | — |
| R1 | `claude/spa-rule-query-editor` | the condition builder and JSON view | F |
| R2 | `claude/spa-alert-rules` | alert rule pages | R1 (same agent) |
| C | `claude/spa-channels` | channel pages, delivery log, names in the delete 409 | F |
| P | `claude/spa-reports` | report pages | F |
| S | `claude/spa-saved-searches` | saved search pages | F; its tasks S3 and S4 need R1 |
| I | `claude/spa-sso-scim` | SSO and SCIM pages | F |
| D | `claude/spa-pages-docs` | PLAN.md and deferred-features.md | all |

After F merges, five agents work in parallel: R1 then R2, C, P, S and I. S builds S1 and S2 first, then merges `origin/dev` once R1 is in.

**Execution:** one agent per PR in its own worktree from `origin/dev`, each followed by an independent review of the PR. The slices share no files, so there is nothing to coordinate while they run. Within a PR the tasks are sequential.

**File ownership.** A slice creates and edits only the files its section lists, plus one new file in `dev/implementation-log/`. If it needs a change in a shared file (anything F lists), it does not make it: it reports it to the coordinator, who makes it on `dev` for all. The likely cases (fixtures, shared components, routes) are already covered by F.

**Other work in flight.** The Teams channel format and the watchlist-scoped and weekly digests may land during this plan. Teams adds one entry to `CHANNEL_FORMATS` (`web/src/lib/channels.ts`, PR F), and the test result on `ChannelDetailView.vue` (PR C) shows `note` when the answer has one. The digest work adds its fields to `ReportFormDialog.vue` (PR P). Whichever merges second makes that edit.

## 2. Rules for every task

1. **Test first.** Write the test, run it, see it fail for the expected reason, write the smallest code that passes, run it again. Before starting read `dev/testing-pitfalls.md` §12 (frontend state), and for Go §10 and §11 (tenant isolation, security enforcement). Before finishing check the tests against them again.
2. New code files start with two `ABOUTME: ` lines (`<!-- ABOUTME: … -->` in `.vue`). Comments describe the code as it is, never what changed.
3. Match the neighbours: `<script setup lang="ts">`, no semicolons, single quotes, `data-testid` on every control a test drives. Name inputs have `maxlength="255"` (design G18). Tests live in a `__tests__` directory beside the file they test.
4. Types come from `components['schemas'][…]` in `@/lib/api/schema`. Do not declare interfaces that repeat a schema. `config`, `conditions` and `query_json` are `unknown` there: parse them with the narrowing functions named in the tasks, not with `as`.
5. Call the API only through `client` from `@/lib/api/client`. Load through `useOrgResource`. Wrap every mutation in `try`/`catch` and show a failure where the user acted: no empty `catch`.
6. Tests mock `@/lib/api/client` with `vi.mock`, as `views/__tests__/WatchlistListView.test.ts` does, and answer with `ok()` and `problem()` from `@/__tests__/fixtures`. Assert the request (path, params, body) and what the user sees, never that a mock returned what it was told to. Do not mock the shared composables and components: mount them for real.
7. Do not add dependencies, stores, a data-fetching library or a form library. Do not restyle or refactor existing pages beyond what a task names. Do not edit PLAN.md in a slice; PR D does.
8. **The standard state tests**, called "the state tests" below, for each page: loading text; content; empty; error, and "Try again" sends the request again; forbidden for the lowest role that lacks access, with no request sent; suspended (403 `urn:cvert:error:org_suspended`); org switch (`auth.setActiveOrg('org-2')`) reloads with the new ID and, on a paged list, without the earlier cursor, or goes to the list on detail, new and edit pages; write controls absent for each lower role. Detail pages also: 404, and a changed `:id` loads the other record.
9. **Checks before each commit that ends a task:**

```bash
cd web && npm run lint && npm run type-check && npx vitest run src/<the files you touched>
git status --short        # lint applies fixes; stage only your own files
```

   Before the PR: the whole frontend suite (`npx vitest run`) and `npm run build-only`. PRs with Go changes also: `golangci-lint run`, and `go test` for the packages named in the task. Go packages that embed the SPA need `web/dist` (CLAUDE.md, "Worktree base branch").
10. Then the screenshots of the section (appendix A). Look at each one: no overflow, clipped text or missing focus ring. The app has only its dark theme (`<html class="dark">`). Fix what you see. They are evidence for you and the reviewer, and are not committed.
11. One entry in `dev/implementation-log/` per PR (naming rules in its README).
12. Each PR body lists the exact test commands and results, what was not verified, and choices the plan left open.
13. **Set-up of a worktree:** `npm ci` in `web/` if it has no `node_modules`. Stage neither it nor `web/dist`.

## 3. PR F: foundation

Two independent halves, in separate commits: F1 to F5 Go and generated files, F6 to F10 web.

### F1. Rename and duplicate-name conflicts, and warnings among errors (design G3, G4, G5)

Files: `internal/api/{alert_rules,channels,reports,saved_searches}.go` and their `_test.go`.

- `updateAlertRuleHandler`, the channel and report patch handlers, and `createSavedSearchHandler` and `patchSavedSearchHandler`: when the store error satisfies `isUniqueViolation`, answer 409, as the create handlers do (`alert_rules.go:335`). Details: reuse the create texts ("an alert rule with this name already exists", …); for saved searches "another saved search by the same person has this name" (names are unique per creator, and an admin may rename another member's shared search).
- Create and patch of an alert rule: replace the hand-built `details` loops with `dslErrorDetails(valErrs)`.
- Tests, one per handler, through the router: create A and B, rename B to A → 409, and B still has its name. Saved search: the same user creates a duplicate → 409; *another* member of the same org creates the same name → 201; a renamed duplicate → 409, also when an admin renames another member's shared search to a name that member uses. Rule: a body with one error and one warning (`description_primary contains "ab"` warns for fewer than 3 characters; `cvss_v3_score contains 7` is an error) → `errors[]` holds only the error, at `body.conditions[1].cvss_v3_score`, on both create and patch.
- Do not change `parseDSL` or the validator.

### F2. Fields the pages need (design G1, G2, G7, G12)

Files: `internal/api/{saved_searches,channels,alert_rules,reports,deliveries,scim_admin,openapi_spec}.go`, `internal/store/queries/{notification_channels,alert_rule_channels,report_channels}.sql`, `internal/store/{notification_channel,alert_rule_channel,report_channel}.go`, `internal/store/generated/` (by sqlc), tests beside each.

- `savedSearchEntry.is_creator` (bool, always present): the row's `user_id` equals the caller's. Every response with a saved search carries it: create, list, get, patch. Create, patch and delete also put the result of `savedSearchToEntry` in audit entries; keep the field out of those, since it depends on who reads. So leave `savedSearchToEntry` as it is, and add a response struct that embeds its result and adds `is_creator`. huma leaves out the fields of an embedded type whose name is not exported, as the comment on `DeliveryEntry` says: give the embedded type an exported name of its own and the response struct the name `savedSearchEntry`, so the schema stays `SavedSearchEntry`. Add it to `TestOpenAPISpec_EmbeddedFieldsDocumented`. Test: a shared search reads `true` for its creator and `false` for another member, in list and get.
- `ChannelEntry.has_secondary_secret` (bool, always present). Add `(signing_secret_secondary_enc IS NOT NULL)::boolean AS has_secondary_secret` to the create, get, list and update queries and to `ListChannelsForRule` and `ListChannelsForReport`. Never select the ciphertext for this. `ChannelEntry` is built inline in six places (`alert_rules.go:1229`, `channels.go:156, 213, 239, 326`, `reports.go:522`): build it in one function. Test: false after create, true after rotate, false after clear, in get and list; false for email. Run `sqlc generate` (command in F5) before building.
- `DeliveryEntry.rule_id` becomes `*string` with `omitzero` and `nullable:"false"`, like `report_id`, in both list and detail. Test with a digest delivery row: `rule_id` absent, `report_id` present; and with an alert delivery: the reverse.
- `enum` tags on response fields: channel `type` (`webhook,email`); delivery `kind` (`alert,digest,resolution`) and `status` (`pending,processing,succeeded,failed,cancelled`); report `status` (`active,paused`) and `severity_threshold` (`critical,high,medium,low`); SCIM `default_role` (`viewer,member`) and `mapped_role` (`viewer,member,admin`). The same enum on the `status` query parameter of `specListDeliveriesInput`. Take each list from the migration's CHECK constraint, not from this line. `mapped_role` can be null, and `TestOpenAPISpec_NullableEnumsListNull` requires null among its values: give the two response structs that have it a `TransformSchema` that returns `enumsAllowNull(s)`, as in `check.go`. Response fields only: an enum on a *request* struct could change what the API refuses, so check that no tagged struct is also decoded from a request. Enums and the optional `rule_id` change field types in the generated Go client: after F5, fix the callers in `cmd/cvert` and `internal/mcpserver` that stop compiling.

### F3. SSO, channel test and binding (design G6, G9, G10, G11)

Files: `internal/api/{sso,alert_rules,openapi_spec}.go` and tests.

- `patchSSOHandler`: a present `client_secret` that is blank after trimming → 422 at `body.client_secret`. A changed `issuer_url` whose scheme or host differs from the stored one (compare parsed, case-insensitively, with the port or its scheme's default), with no `client_secret` in the request → 422 at `body.client_secret`: "client_secret is required when the issuer moves to another host". Check this after `validateIssuerURL`, whose messages `TestPatchSSO_RefusesUnsafeIssuer` expects. `TestPatchSSO_EvictsOIDCProviderCache` moves the issuer to another host without a secret: add one to its request. Tests: blank refused and the stored ciphertext unchanged; other host without a secret refused and the row unchanged; other host with a secret accepted; same host with another path accepted without one.
- `bindRuleChannelHandler`: `GetAlertRule(orgID, ruleID)` first, nil → 404, as `bindChannelToReportHandler` does. Tests: unknown rule → 404; a rule of another org → 404 and no row in `alert_rule_channels`.
- `test-channel` operation: declare 200 and 502 with `TestChannelResult`, following the explicit `Responses` of `create-alert-rule` (`openapi_spec.go:991`), and the problem default. No handler change.

### F4. The vocabulary generator (design 8.1)

Files: `internal/alert/dsl/cmd/uivocabulary/{main,main_test}.go`, `internal/alert/dsl/generate.go` (the `go:generate` line), `internal/alert/dsl/validator.go` and `compiler.go` (export `MaxConditions`), `web/src/lib/alertRules/vocabulary.gen.ts`.

Copy the structure of `cmd/rulecatalog`: a pure `render() ([]byte, error)`, a `-o` flag, and a drift test that compares the committed file with `render()`. Fields sorted by name, operators in registry order. Output shape, exactly:

```ts
// ABOUTME: The alert rule language's fields, operators and values, generated from the server's field registry.
// ABOUTME: Code generated by internal/alert/dsl/cmd/uivocabulary; DO NOT EDIT. Run: go generate ./internal/alert/dsl/

export const MAX_CONDITIONS = 100

export const VOCABULARY = [
  { name: 'affected.cpe_product', type: 'product', operators: ['eq', 'in'], nullable: false },
  { name: 'affected.ecosystem', type: 'ecosystem', operators: ['eq', 'neq', 'in', 'not_in'], nullable: false, values: ['AlmaLinux', …], suffixed: ['Debian', …] },
  { name: 'severity', type: 'enum', operators: ['eq', 'neq', 'in', 'not_in'], nullable: false, values: ['critical', 'high', 'medium', 'low', 'none'] },
  …
] as const

export type VocabularyField = (typeof VOCABULARY)[number]
export type FieldName = VocabularyField['name']
export type Operator = VocabularyField['operators'][number]
export type ValueType = VocabularyField['type']
```

Type codes from `TypeDesc`: number → `number`; datetime (RFC 3339) → `datetime`; boolean → `boolean`; string → `string`; enum → `enum`; string array → `stringList`; text → `text`; affected product → `ecosystem` if it has enum values, else `text`; full-text search → `search`; CPE vendor:product → `product`. Any other text is an error from `render`.

Tests: `TestUIVocabularyCurrent` (drift); every registered field appears once; an unknown `TypeDesc` is an error (test the mapping function). `npm run lint` must leave the generated file unchanged: run it, and if it does not, change the generator's output, not the lint configuration.

### F5. Regenerate

```bash
go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.30.0 generate      # already run in F2; must change nothing
GENERATE_OPENAPI=1 go test -count=1 -run '^TestOpenAPISpec$' ./internal/api/
web/node_modules/.bin/openapi-typescript openapi.json -o web/src/lib/api/schema.d.ts
go generate ./internal/apiclient/gen/
go test -count=1 -run 'TestOpenAPISpec|TestOpenAPISecurity_TableCoversEveryOperation|TestKeyScopeRouteInventory|TestResponseEncoding' ./internal/api/
go test -count=1 -run TestClientInStep ./internal/apiclient/gen/
go test -count=1 ./internal/alert/dsl/... ./cmd/cvert/ ./internal/mcpserver/
```

Read the diff of `openapi.json`: it must contain only the changes of F2 and F3.

### F6. Areas, roles and the sidebar (design 2, 3)

Files: `web/src/composables/useOrgRole.ts`, `web/src/router/areas/{types,alertRules,savedSearches,reports,channels,identity,index}.ts`, `web/src/router/index.ts`, `web/src/components/AppSidebar.vue`, `web/src/views/{MembersView,GroupsView}.vue`, tests `composables/__tests__/useOrgRole.test.ts`, `components/__tests__/AppSidebar.test.ts`, `router/__tests__/guards.test.ts`.

```ts
// composables/useOrgRole.ts
export type OrgRole = 'viewer' | 'member' | 'admin' | 'owner'
export function roleAtLeast(role: string | undefined, min: OrgRole): boolean   // an unknown role is below viewer
export function useOrgRole(): { role: ComputedRef<string | undefined>; atLeast: (min: OrgRole) => boolean }

// router/areas/types.ts
export interface NavItem { label: string; to: string; icon: Component; minRole?: OrgRole }
export interface OrgArea { routes: RouteRecordRaw[]; main: NavItem[]; settings: NavItem[] }
```

- Each area file exports `const area: OrgArea = { routes: [], main: [], settings: [] }` under its own name (`alertRulesArea`, …). `index.ts` exports `orgAreas`, in the order alertRules, savedSearches, reports, channels, identity.
- The router spreads `orgAreas.flatMap((a) => a.routes)` after the groups route. The sidebar appends `main` and `settings` of each area to its own two lists and drops items the role does not reach.
- `titleGuard` moves focus to the `<h1>` only when `to.path` differs from `from.path`. It runs after every navigation, so a filter kept in the URL would otherwise lose focus on each change. Test: a change of the query alone leaves focus where it is.
- Sidebar: one `v-for` over sections instead of the link markup three times. Active when `path === to || path.startsWith(to + '/')`, with `aria-current="page"`.
- `MembersView` and `GroupsView` use `useOrgRole` and `roleAtLeast` in place of `ROLE_HIERARCHY`. Their tests pass unchanged.
- Tests: `roleAtLeast` over all 16 pairs plus an unknown role; with a mocked area, an owner-only item is absent for admin and present for owner; `/settings/sso-other` does not mark `/settings/sso` active; `/watchlists/w1` marks Watchlists.

### F7. Loading and page states (design 4)

Files: `web/src/composables/useOrgResource.ts`, `web/src/components/{PageState,EmptyState}.vue`, `web/src/lib/api/problems.ts`, tests beside each.

```ts
export type ResourceStatus = 'loading' | 'ready' | 'notFound' | 'suspended' | 'upgrade' | 'forbidden' | 'error'
export interface ApiResult<T> { data?: T; error?: unknown; response: Response }
export function useOrgResource<T>(
  load: (orgId: string, signal: AbortSignal) => Promise<ApiResult<T>> | null,   // null: nothing to ask for
  options: { fallback: string; minRole?: OrgRole; onOrgChange?: () => void },
): {
  data: ShallowRef<T | null>
  status: Ref<ResourceStatus>
  message: Ref<string>          // the text for every status except loading and ready
  stale: Ref<boolean>           // the last refresh failed; data is the earlier result
  reload: () => Promise<void>   // clears data, shows loading
  refresh: () => Promise<void>  // keeps data on screen
}
```

- Loads once on creation. A change of `auth.activeOrgId` calls `onOrgChange` if given, else `reload`. A role below `minRole` gives `forbidden` and sends nothing, and is evaluated again after an org change. Its message is "This page needs the <role> role or higher."
- Every load aborts the one before it and carries a number; a result with an old number is dropped. A `load` that rejects is `error`, unless the abort caused it. After unmount nothing is written.
- `refresh` that fails with 404, `suspended` or `forbidden` takes that status, since the content is no longer valid. Any other failure only sets `stale`.
- Use `reload` when a filter or page changes, and keep filters and `PagerButtons` outside `PageState`, as `CveSearchView` does: inside it they would be removed while loading, and keyboard focus with them.
- A `load` that returns null sends nothing: the status is `suspended` or `ready` with null data, after the `minRole` check. A view for both a new record and an existing one returns null on its new route.
- Write `onOrgChange` with a block body, `() => { reset(); void reload() }`: with `() => reload()` TypeScript cannot infer the type of `reload`.
- The composable does not watch route parameters: a page that has one watches it and calls `reload`.
- A paged list passes an `onOrgChange` that calls `reset()` of `usePagination`, clears a filter that holds an ID (the delivery log's channel), and then calls `reload` once: a cursor or ID of one org means nothing in another.
- A filter kept in the URL is written with `router.push`, and the page loads from a watcher on `route.query`, so back and forward work.

`PageState.vue`: props `status`, `message`, `loadingText`, `empty?: boolean`, `back?: { label: string; to: string }`; emits `retry`; slots default, `empty`, `notFound`. An always present `aria-live="polite"` element holds every state except the default slot's content, which is its sibling (design 4). `error` has `role="alert"` and a button `data-testid="retry"`. `EmptyState` uses `h2`.

`problems.ts` gains `PROBLEM_TIER_LIMIT`, `PROBLEM_DRY_RUN_BUSY`, `PROBLEM_DRY_RUN_TIME_LIMIT`, `PROBLEM_RATE_LIMITED` (values from `internal/api`, not from memory) and:

```ts
// Sorts a 422's messages by form field. locations maps a location prefix to a field name;
// the longest matching prefix wins, and a prefix matches at '.', '[' or the end.
// rest holds every message that matches none, and the detail when the problem has no errors[].
export function splitFieldErrors<K extends string>(
  error: unknown, locations: Record<string, K>, fallback: string,
): { fields: Partial<Record<K, string>>; rest: string[] }

// The messages at or under the named members of base, with locations relative to it: what
// QueryEditor takes as submitErrors. Name the same members in splitFieldErrors, so that rest
// does not repeat them.
export interface FieldError { location: string; message: string }
export function errorsUnder(error: unknown, base: string, members: string[]): FieldError[]
```

Tests: each status from its response; an overtaken response is dropped (resolve the second before the first); org change; `refresh` failure keeps data and sets `stale`; `body.config` does not match `body.configuration`; two messages at one field are joined.

### F8. Dialogs, copying, pager and form controls (design 5, 6, 9)

Files: `web/src/components/{ConfirmDialog,OneTimeSecretDialog,CopyField,PagerButtons}.vue`, `web/src/components/ui/native-select/{NativeSelect.vue,index.ts}`, `web/src/components/ui/textarea/{Textarea.vue,index.ts}`, `web/src/views/CveSearchView.vue`, tests.

- `ConfirmDialog`: props `open`, `title`, `description`, `confirmLabel`, `pendingLabel`, `phrase?: string`, `action: () => Promise<string | null>` (null is success; a string is the error to show); emits `update:open` and `done`. A second click while pending does nothing. Closing is blocked while pending. An `action` that rejects shows "Something went wrong. Please try again." With `phrase`, the button is enabled only on an exact match after trimming. Test IDs `confirm-action`, `confirm-cancel`, `confirm-phrase`, `confirm-error`. Build it on `ui/alert-dialog` with a plain `Button` for the action, as `WatchlistListView` does, so that it stays open during the request. The slot `error`, with `message`, replaces the error's text where it needs a link. After a failure keyboard focus goes back to the control that ran the action.
- `CopyField`: props `label`, `value`, `testid`. Copy uses `navigator.clipboard?.writeText`. If that is missing or rejects, it selects the input's text and shows "Press Ctrl+C to copy". The outcome is announced with `role="status"`.
- `OneTimeSecretDialog`: props `secret: string | null` (open while not null), `title`, `description`, `label`; emits `close`. Prevents close on escape and on interaction outside. Done is disabled until the checkbox is checked, and the checkbox is reset for the next secret. On close, focus goes to the last control used outside a dialog, so mount it with the page and not with `v-if`.
- `PagerButtons`: props `hasPrev`, `hasNext`, `disabled?`; emits `prev`, `next`; keeps the test IDs `prev-page` and `next-page`. Pass `disabled` while a page loads: when it ends, keyboard focus goes back to the pressed button, or to the other one at the end of the list. `CveSearchView` uses it, and its tests pass unchanged.
- `NativeSelect` and `Textarea`: `v-model` and attribute pass-through with the classes of `ui/input`, nothing more.
- Tests: all of the above, with `clipboard` undefined, rejecting and working; the secret is not in `document.body` after `secret` becomes null.

### F9. Channel bindings, dates and fixtures (design 9)

Files: `web/src/components/ChannelBindings.vue`, `web/src/lib/dates.ts`, `web/src/lib/channels.ts`, `web/src/views/WatchlistListView.vue`, `web/src/__tests__/fixtures.ts`, tests.

- `ChannelBindings`: props `resource: 'alert-rules' | 'reports'`, `id: string`, `canEdit: boolean`, `emptyWarning: string`. Loads the org's channels and the bound ones, and shows the bound ones; with `canEdit` also a checkbox for every channel. A change sends `PUT` or `DELETE …/channels/{channel_id}` at once, disables that row meanwhile, and on failure restores the box and shows the message at the row. A `DELETE` that answers 404 counts as removed. No channels in the org at all: a link to `/settings/channels`. While loading or after a failed load it does not show `emptyWarning`.
- `lib/channels.ts`: `CHANNEL_FORMATS = [{ value: 'json', label: 'JSON', typeLabel: 'Webhook' }, { value: 'slack', label: 'Slack', typeLabel: 'Slack' }] as const`; `channelTypeLabel(entry): string` (the format's `typeLabel`, "Email" for email, "Webhook" for an unknown format) and `channelDestination(entry): string`, narrowing `config` from `unknown`. PR C adds nothing to this file.
- `dates.ts`: move `formatRelativeTime` from `WatchlistListView` unchanged; add `formatDateTime(iso, timeZone?)`: date, time and zone abbreviation, in UTC when the browser does not know the zone.
- `fixtures.ts`: add `makeAlertRule`, `makeAlertEvent`, `makeChannel` (webhook), `makeEmailChannel`, `makeDelivery`, `makeReport`, `makeSavedSearch`, `makeSSO`, `makeSCIMConfig`, `makeSCIMGroup`, `makeDryRun`, typed by schema and with plausible masked values (`https://hooks.example.com/***`). `problem()` takes an optional fourth argument `{ errors?, headers? }`, and the `response` of `ok()` and `problem()` has a real `Headers`: slices test 422 `errors[]` and `Retry-After`.

### F10. Finish

Whole frontend suite, `npm run build-only`, `golangci-lint run`, and `go test ./internal/api/ ./internal/store/ ./internal/alert/... ./cmd/cvert/ ./internal/mcpserver/ ./internal/apiclient/... -count=1 -timeout=600s`. Screenshots: `/watchlists` and `/cves` for a viewer and an owner, at both widths, to see that nothing changed.

**Accepted when:** the five area files are empty and the SPA looks as before; no page has its own role table; every design gap marked "Foundation" has a test that failed before the fix.

## 4. PR R1: the query editor

Files, all new, with tests beside them: `web/src/lib/alertRules/{draft,labels,describe}.ts`, `web/src/composables/useQueryValidation.ts`, `web/src/components/alertRules/{QueryEditor,ConditionBuilder,ConditionRow,ValueEditor,EcosystemListEditor}.vue`. Design section 8.

### R1.1 Labels and descriptions

`labels.ts`: `FIELD_LABELS` `satisfies Record<FieldName, string>` ("CVSS v3 score", "In CISA KEV", …), `OPERATOR_LABELS` `satisfies Record<Operator, string>` ("is", "is not", "is one of", "contains all of", "is at least", …), and field groups for the select's `<optgroup>`: Identity, Severity and scores, Exploitation, Affected software, Text, Dates. A test checks that the groups hold every `FieldName` exactly once.

`describe.ts`: `describeCondition(condition: unknown): string`. "Severity is one of critical, high". A field or operator outside the vocabulary, or a value of an unexpected type, gives the JSON of the condition.

### R1.2 Drafts

```ts
export interface RuleQuery { logic: 'and' | 'or'; conditions: unknown[] }
export type EditorKind = 'number' | 'datetime' | 'boolean' | 'choice' | 'choices'
  | 'ecosystem' | 'ecosystems' | 'text' | 'lines'
export interface ConditionDraft { key: number; field: FieldName; operator: Operator; text: string; items: string[] }
export interface QueryDraft { logic: 'and' | 'or'; conditions: ConditionDraft[] }

export function editorKind(field: FieldName, operator: Operator): EditorKind
export function emptyCondition(field?: FieldName): ConditionDraft
export function isComplete(draft: QueryDraft): boolean
export function queryFromDraft(draft: QueryDraft): RuleQuery        // call only when complete
export function draftFromQuery(query: unknown):
  | { ok: true; draft: QueryDraft } | { ok: false; index: number | null; reason: string }
export function sameQuery(a: RuleQuery, b: RuleQuery): boolean      // deep equality, key order ignored
```

- `items` is used by `choices` and `ecosystems`; every other kind uses `text`. `lines` holds one value per line in `text`: trimmed, blank lines dropped. `boolean` holds `'true'` or `'false'`.
- A draft is complete when it has at least one condition and each is complete. `text` is complete when it is not empty, and is sent as typed, spaces included. `boolean`, `choice` and `ecosystem` are complete when a value is chosen. `number` is complete when `Number(text)` is finite and `text` is not blank. `datetime` when it matches RFC 3339 and parses. A list needs at least one entry.
- `draftFromQuery` ends by comparing `queryFromDraft(draft)` with the input through `sameQuery`. Keep that comparison even where it looks redundant: it is what prevents silent loss. It also refuses a draft that is not complete: the API accepts `severity in []`, which the builder would show as unfinished and block.
- Tests: for *every* field and operator of `VOCABULARY`, a sample value survives query → draft → query. Representable: `Debian:13`; `2024-01-01T00:00:00+02:00` and one with fractional seconds; `0`; `1e-7`. Not representable, with the right index and a reason: unknown field; unknown operator; a severity outside the enum; an ecosystem outside the vocabulary; `" padded "` in a list; an extra key in a condition; an extra key beside `logic` and `conditions`; a line break in a `text` value (a one-line input drops it); an `in` whose value is not an array; `severity in []`; `logic: "xor"`; a missing `conditions`.

### R1.3 Value editors and the builder

`ValueEditor` renders by `EditorKind`, with a `never` check at the end. `datetime`: `<input type="datetime-local" step="1">` labelled "(UTC)" when `text` is empty or has the form `YYYY-MM-DDTHH:MM:SSZ`, writing that form (add `:00` when the browser omits seconds); otherwise a text input with the stored string. `ConditionBuilder` and `ConditionRow` as in design 8.4 and 10 (fieldset, focus after add and remove, announcements). Rows are keyed by `key`, never by index.

Tests: request-shaped output for one editor of each kind; changing the field resets operator and value; changing `eq` to `neq` keeps the value and `eq` to `in` does not; focus after adding and removing (first, middle, last, only); "Add condition" disabled at `MAX_CONDITIONS`.

### R1.4 Validation and the two views

`useQueryValidation(query: Ref<RuleQuery | null>, watchlistIds: Ref<string[]>)` returns `errors`, `warnings` (each `{ index, message }`), `state: 'idle' | 'checking' | 'checked' | 'failed'`. Debounce 500 ms, abort the older request, drop late answers, nothing sent for null. The endpoint answers 200 for an invalid rule. A 422 (a body it cannot read as a rule) is turned into errors by location; any other failure is `failed`. In the builder, record the drafts' keys when a request is sent and attach each message to the key at its index, so that rows moved or removed meanwhile do not take another row's message. The JSON view lists messages as "Condition 3: …".

`QueryEditor.vue`, the only component other PRs import:

```ts
defineProps<{ initial: RuleQuery | null; watchlistIds?: string[]; submitErrors?: { location: string; message: string }[] }>()
defineEmits<{ change: [state: { query: RuleQuery | null; blocked: boolean }] }>()
defineExpose({ focusFirstError })   // () => void; also shows the messages of incomplete conditions
```

- `initial: null` starts with one empty condition and `and`. An `initial` that `draftFromQuery` refuses opens in JSON with the reason above it.
- `initial` is read once, at mount. The parent mounts the editor when the record is loaded and gives it the record's ID as `key`.
- `query` is null while the draft is incomplete or the JSON is not an object with exactly `logic` ("and" or "or") and `conditions` (an array).
- A parent whose Save is pressed while `blocked` sends nothing and calls `focusFirstError()`. It does not disable the button for that reason. `blocked` is true while `query` is null or the last completed check found errors. A failed check does not block.
- `submitErrors` locations are relative to the query (`conditions[2].severity`, `conditions`); the caller strips its own prefix.
- `change` is also emitted once after mount, so the parent never guesses.

Tests: a full flow in the builder with the emitted query; JSON → Builder refused for an unknown field, with the text unchanged; invalid JSON blocks, as do `logic: "xor"` and an extra `watchlist_ids`, with a message; validation messages stay with their condition after an earlier one is removed; index −1 above the list; a warning does not block; two quick edits send one request; an older answer after a newer one is ignored; validation 429 leaves `blocked` false and says the check failed; vitest fake timers for all delays.

**Accepted when:** the round-trip test covers the whole vocabulary by iterating over it, and adding a fake field to `vocabulary.gen.ts` makes `npm run type-check` fail (try it and undo it; report the errors in the PR).

**Screenshots:** none of its own; R2 shows the editor.

## 5. PR R2: alert rule pages

Files: `web/src/router/areas/alertRules.ts`; `web/src/views/alertRules/{AlertRuleListView,AlertRuleDetailView,AlertRuleEditView}.vue`; `web/src/components/alertRules/{RuleStatusBadge,RuleMatches,DryRunPanel,WatchlistPicker}.vue`; `web/src/composables/useActivationPolling.ts`; tests. Design 7.1, 8.4 to 8.6.

- **R2.1 List.** Status filter in the URL, `limit: 20`, `usePagination`, `PagerButtons`. Changing the filter resets to the first page. The routes are registered here. Tests: the state tests; request parameters with and without a filter; Next sends the cursor and Previous the earlier one; back and forward in the browser follow the filter.
- **R2.2 Detail.** Summary, `ChannelBindings`, `RuleMatches`, Activate, Disable and Delete. Disable shows for `active` and `activating`, Activate for `draft`, `error` and `disabled`. Activate and Disable send only `{ enabled }`. Delete needs the typed name for `active` and `activating` only. Tests: the state tests; the exact PATCH bodies; the phrase for each of the five statuses; no Edit link while `activating`.
- **R2.3 Polling.** `useActivationPolling(status, refresh)` with VueUse's `useDocumentVisibility`: 5 seconds for a minute, then 15. Tests with fake timers: starts on `activating`, stops on `active`, on unmount and while hidden, resumes when visible, and never runs two requests at once.
- **R2.4 `WatchlistPicker`.** `v-model` of IDs. Loads every page of `list-watchlists` (follow `next_cursor`, stop at 50 pages). IDs not in the list show as "Deleted watchlist". A load failure shows an error and keeps the selected IDs. Tests: three pages; a deleted ID stays in the value until unchecked; a failure does not empty the value.
- **R2.5 New and edit.** One view for both routes. The router reuses the component between the two routes, so watch the route and start again when it changes. It uses `useOrgResource` with `minRole: 'member'`, a `load` that returns null on the new route, and an `onOrgChange` that goes to the list. The view has `QueryEditor`, `WatchlistPicker`, the name, and the buttons of design 7.1. Edit computes the PATCH from the loaded rule: `name` if changed; `logic` and `conditions` if not `sameQuery`; `watchlist_ids` if the set changed. If nothing changed it goes back without a request. 422 locations: `body.name`, `body.watchlist_ids`, and `errorsUnder(error, 'body', ['conditions', 'logic'])` for the editor. 409 on a name goes to the name; 409 because the rule is activating shows the detail. Tests: 201 and 202 both go to the detail; a rename sends exactly `{ name }`; the tier-limit 403; a rule the builder cannot show, renamed, sends exactly `{ name }`.
- **R2.6 Dry run.** Design 8.6. Tests: days 1 and 365 accepted, 0, 366 and 1.5 refused locally; `lookback.partial` shows no number; top-level `partial` alone changes nothing on screen; busy is retried once after `Retry-After` and then reported; the time limit is not retried; the result is marked outdated after an edit and after a watchlist change; the wording contains "match", and never "alerts".

**Accepted when:** create, activate, edit, disable and delete work against a running server, or the PR says that this was not verified; no condition is lost in any path.

**Screenshots:** list with all five statuses; empty list as viewer and as member; detail active, activating, and without channels; editor with five kinds of values and one error and one warning; the JSON view with a refusal; the preview with a result; editor at 375 px.

## 6. PR C: channels and deliveries

Files: `web/src/router/areas/channels.ts`; `web/src/views/channels/{ChannelListView,ChannelDetailView,DeliveryLogView}.vue`; `web/src/components/channels/{CreateChannelDialog,WebhookConfigFields,EmailConfigFields,ChannelSigning,DeliveryLog}.vue`; `web/src/lib/channelConfig.ts`; tests. Go: `internal/store/queries/{notification_channels,report_channels}.sql`, `internal/store/{notification_channel,report_channel}.go` and their `_test.go`, `internal/store/generated/` (by sqlc; no other slice touches it), `internal/api/channels.go`, tests. Design 7.2.

- **C1 Names in the delete 409 (Go, design G8).** A query that lists the names of the active rules and active reports bound to a channel, using the same conditions as `ChannelHasActiveBoundRules` and `ChannelHasActiveBoundReports`, both filtered by org. The handler answers 409 with `channel is used by alert rules "A", "B" and report "C"`, at most five names, then "and 3 more". It replaces the handler's call of `ChannelHasActiveBindings` (`internal/store/report_channel.go:124`). That function and the two it calls are then used only by their own tests: remove the three, their queries, the entry of `ChannelHasActiveBoundRules` in the store interface at the top of `notification_channel.go`, and their tests, after moving each case those tests cover to the new function's tests. Tests: one rule; a rule and a report; seven rules; a draft rule does not block; another org's data never appears. No change to `openapi.json`.
- **C2 `channelConfig.ts`.** `webhookDraft(config: unknown)`, `webhookConfig(draft)`, `sameDestination(a, b)`, and the same pair for email. `sameDestination` compares as the server does (`RedactURL`, `internal/notify/webhook.go`): the scheme without case, the host and port as written. `new URL()` does not: it lower-cases the host and drops a default port. A changed URL that is still masked (`/***`) is refused in the form. Tests: an untouched masked config goes back exactly as read; "Detect" omits `format`; a new host empties the headers.
- **C3 List and create.** Create opens `OneTimeSecretDialog` for a webhook, then goes to the detail page; email goes there at once. Errors at `body.name`, `body.type`, `body.config.url`, `body.config.format`, `body.config.custom_headers…`, `body.config.recipients`. Tests: the state tests; both request bodies; the secret dialog; the tier-limit 403.
- **C4 Detail.** Edit (PATCH with the whole `config` when anything in it changed, only `name` when just the name did), signing with rotate and clear, test, delete. The three outcomes of the test need the response body when `error` is set: openapi-fetch puts a 502's body in `error`, so read `success` and `error` from there and do not pass it to `problemMessage`. Tests: "Clear previous secret" only with `has_secondary_secret`; after rotating it appears; each of 200, 502 and 409; the 409 of a delete with its names; an email channel has no signing section.
- **C5 Delivery log.** `DeliveryLog` with prop `channelId?`, filters in the URL on the page only, 50 per page, expandable payload in a `<pre>` as text (never `v-html`), "Send again" for admins on `failed` only, 429. After a replay it reloads. Tests: the state tests; a digest row links to its report and has no rule link; a payload with `<script>` appears as text.

**Accepted when:** the page documents the signature headers, the signed text and the five-minute window (PLAN.md §11.3), checked against `internal/notify`; no secret is in the DOM after its dialog closes.

**Screenshots:** list; create webhook and email; the secret dialog; detail with a previous secret; a failed test; the delete refusal; delivery log with an expanded payload; list and detail as viewer; detail at 375 px.

## 7. PR P: reports

Files: `web/src/router/areas/reports.ts`; `web/src/views/reports/{ReportListView,ReportDetailView}.vue`; `web/src/components/reports/ReportFormDialog.vue`; `web/src/lib/timeZones.ts`; tests. Design 7.3.

- **P1 `timeZones.ts`.** `timeZoneOptions(stored?: string): string[]`: `UTC`, the browser's zones, and `stored` if missing. `scheduleText(report)`: "Daily at 08:00, Europe/Berlin", with seconds only when they are not zero. Tests: a stored zone the browser lacks is kept.
- **P2 List and create.** The create body has every key the schema requires: `watchlist_ids: []`, `ai_summary: false`, `severity_threshold: null` for all. Errors at `body.name`, `body.scheduled_time`, `body.timezone`, `body.severity_threshold`; 409 at the name. Goes to the detail page. Tests: the state tests and the exact body.
- **P3 Detail and edit.** PATCH with changed keys only. "All severities" is `""`. A stored time with seconds is unchanged unless the time was edited. Pause and Resume send `{ status }`. Delete. `ChannelBindings`. The note about stored watchlists. Tests: each changed field alone; the note only when `watchlist_ids` is not empty; next run shown in the report's zone.

**Accepted when:** nothing on the page suggests that a report can be limited to watchlists.

**Screenshots:** list; empty list; form; detail active and paused; detail without channels; 375 px.

## 8. PR S: saved searches

Files: `web/src/router/areas/savedSearches.ts`; `web/src/views/savedSearches/{SavedSearchListView,SavedSearchDetailView,SavedSearchEditView}.vue`; `web/src/lib/savedSearches.ts`; tests. Design 7.4.

- **S1 List.** Filter in the URL, sent as `visibility`. Tests: the state tests; "Yours" follows `is_creator`.
- **S2 Detail.** Runs at once (`POST …/execute` with `cursor` and `limit: 25` in the query), `CveResultsTable`, `PagerButtons`. Edit and Delete by the rule of design 7.4: write `canModify(entry, role)` in `lib/savedSearches.ts` and test the full table (creator or not, shared or not, viewer, member, admin). A failed run does not hide the search. The query in words uses `describeCondition` of R1; until R1 is merged leave that line out. Tests: the state tests; 422; paging.
- **S3 New (needs R1).** One view with S4. Forbidden below member, suspended, org switch and reuse between the two routes as in R2.5. `QueryEditor` without `watchlistIds`. Body `{ name, query_json, is_shared }`. A 422 under `body.query_json` is passed on as `submitErrors` with `errorsUnder(error, 'body.query_json', ['conditions', 'logic'])`; one at `body.query_json` goes to the summary. 409 at the name.
- **S4 Edit (needs R1).** PATCH with changed keys only; `query_json` only if not `sameQuery`; `nl_query` never. The page is forbidden when `canModify` is false. An admin who stops sharing another member's search can no longer read it: go to the list after that save, not to the detail. Tests: that case; a renamed search sends `{ name }`; a query the builder cannot show is kept.

**Accepted when:** a member sees no Edit on another person's shared search and an admin does.

**Screenshots:** list with own and shared entries; detail with results and with none; an invalid stored query; the editor; 375 px.

## 9. PR I: SSO and SCIM

Files: `web/src/router/areas/identity.ts`; `web/src/views/identity/{SSOSettingsView,SCIMSettingsView}.vue`; `web/src/components/identity/{SSOConnectionForm,SSODomains,SSOLinks,SCIMGroupsTable,SCIMMappingDialog}.vue`; `web/src/lib/identityUrls.ts`; tests. Design 7.5 and 7.6. Run the `security-review` skill on the diff before the PR.

- **I1 `identityUrls.ts`.** The two redirect URIs, sign-in address, link address and SCIM base URL from an origin and IDs. Its test states the full literal addresses; take the paths from the routes in `internal/api/server.go`, not from this plan.
- **I2 SSO form.** `minRole: 'owner'`. Create, and PATCH with changed keys only; `client_secret` only when typed, and required on create and when the issuer's scheme or host changed. Clear the field after a successful save. Tests: the state tests (404 is the set-up form; 403 tier-limit is `upgrade`); an admin sends no request; an empty secret is not in the body; `***` never appears in an input; scopes without `openid` are refused in the form.
- **I3 Domains, links, delete.** Domains trimmed, lower-cased, de-duplicated; removing one asks first; 409 and 422 shown at the field. Links are plain `<a target="_blank" rel="noopener">`, present only when enabled. Delete with the typed display name and its 409. Tests for each.
- **I4 SCIM configuration.** `minRole: 'admin'`; owner controls by role. Create → token dialog; 400 → link to the SSO page; rotate → confirm → token dialog; the prefix on the page updates; delete with the typed org name. Tests: the state tests; an admin sees values and no controls; the token is gone from the DOM after closing.
- **I5 Groups and mapping.** PATCH with changed keys only: `""` clears the role and `null` clears the group. A changed role is confirmed with the member count; a changed group alone is not. A failed `list-groups` leaves the role editable. Tests: the four clear and set cases; unchanged keys absent.

**Accepted when:** no secret or token is ever in a URL, storage, a toast or the console, and the security review has no open finding.

**Screenshots:** SSO not configured and configured; the tier message; as admin (forbidden); SCIM not configured as admin and as owner; the token dialog; groups and the mapping dialog; 375 px.

## 10. PR D: documents

After all slices are in: PLAN.md §18 ("Planned and not built", the status table), §20.2 (built and not built) and the pointer to the design; `dev/deferred-features.md` §1.4 (the preview is a button, with the reason), §1.7 (which actions ask for a phrase) and §3.2; the design's status line. Then the whole flow once against a running server: SSO aside, create a webhook channel, a rule bound to it, a report and a saved search as owner, and look at each as viewer.

**Definition of done for the whole:** every route of design section 2 is reachable from the sidebar by the roles that may read it; `npx vitest run`, `npm run lint`, `npm run type-check`, `go test ./... -count=1 -timeout=600s` and `golangci-lint run` pass on `dev`.

## Appendix A: screenshots

The Vite dev server with the API answered by Playwright, so neither Postgres nor a Go server is needed. This recipe was run on 2026-12-22 for `/watchlists`. Playwright and its browser come from the cloud environment's image, not from `package.json`; do not add them. Elsewhere, use any browser. Keep script and images outside the repository.

```bash
cd web && ./node_modules/.bin/vite --port 5199 --strictPort > "$OUT/vite.log" 2>&1 &   # one port per agent
BASE=http://localhost:5199 OUT=<dir> NODE_PATH=/opt/node22/lib/node_modules \
  PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers node shot.cjs
# afterwards stop the process you started, by its PID
```

```js
const { chromium } = require('playwright')
const { BASE, OUT } = process.env
const ORG = '11111111-1111-4111-8111-111111111111'
const me = (role) => ({ user_id: 'u1', email: 'sam@example.com', display_name: 'Sam Carter', is_site_admin: false,
  force_password_reset: false, has_password: true, orgs: [{ org_id: ORG, name: 'Acme', role, suspended: false }] })

async function shoot(browser, { name, path, role = 'owner', width = 1280, height = 800, answers, act }) {
  const page = await browser.newPage({ viewport: { width, height } })
  await page.route('**/api/v1/**', (route) => {
    const url = new URL(route.request().url())
    const key = `${route.request().method()} ${url.pathname.replace('/api/v1', '').replace(`/orgs/${ORG}`, '')}`
    if (key === 'GET /auth/me') return route.fulfill({ json: me(role) })
    const answer = answers[key]
    if (typeof answer === 'function') return answer(route)   // for another status
    if (answer) return route.fulfill({ json: answer })
    console.error('unanswered:', key)
    return route.fulfill({ status: 404, contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'about:blank', status: 404, title: 'Not Found', detail: `no answer for ${key}` }) })
  })
  await page.goto(BASE + path)
  await page.waitForSelector('h1')
  await page.waitForLoadState('networkidle')
  if (act) await act(page)
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true })
  await page.close()
}

;(async () => {
  const browser = await chromium.launch()
  await shoot(browser, { name: 'watchlists', path: '/watchlists', answers: { 'GET /watchlists': { items: [] } } })
  await browser.close()
})()
```

These answers are invented, so a screenshot shows layout and not that the page works with the server.
