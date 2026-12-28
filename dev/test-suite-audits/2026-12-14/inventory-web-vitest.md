# Test-suite audit, 2026-12-14: Vitest suite (`web/`)

Inventory and findings for the SPA's Vitest suite, written by the `web` session of the audit campaign. The campaign rules are in `CAMPAIGN.md` in this directory (scope, run discipline, what a fix PR must show).

Audited commit: `36c52358` (`origin/dev`, merge of PR #324). All paths below are relative to `web/` unless they start with another top-level directory. Commands are run from `web/`.

`BASE` is `~/.local/state/cvert-test-audit/2026-12-14/baseline/vitest.json`, the orchestrator's one timed JSON report. `RUNS` is `~/.local/state/cvert-test-audit/2026-12-14/runs/web/`, this session's logs. Both are outside the repository.

## Summary

- 50 spec files, 696 tests, 17.95 s wall-clock in the baseline. Output is clean: a full run printed no Vue warning, stderr block or unhandled rejection.
- The time goes into per-file import and environment setup, not into tests (summed over workers: environment 176.95 s, import 158.61 s, tests 22.13 s).
- 20 tests pass while the behaviour they name is broken. 19 are shown by breaking the production code; 1 more (the router fallback-title test) never reaches the branch its title names.
- 19 tests verify two components that no source file imports, `FeedStatusView.vue` (13) and `ErrorAlert.vue` (6). The routed feeds page, `AdminFeedsView.vue`, has no spec.
- No test asserts only the return value of its own mock, and no two tests are provably identical. No deletion is proposed.

## 1. Shape

```
git ls-files 'src/*.test.ts' | wc -l                 # 50
jq '.numTotalTests' BASE                             # 696
jq -r '.testResults[] | [(.name|sub(".*/web/src/";"")|sub("/__tests__/.*";"")), (.assertionResults|length)] | @tsv' BASE \
  | awk -F'\t' '{f[$1]++; t[$1]+=$2} END{for(d in f) print d"\t"f[d]"\t"t[d]}'
```

| Directory under `src/` | Files | Tests |
|---|---|---|
| `components` | 3 | 22 |
| `components/account` | 2 | 15 |
| `components/auth` | 3 | 23 |
| `components/cve` | 5 | 93 |
| `components/mfa` | 2 | 13 |
| `components/settings` | 3 | 32 |
| `components/watchlist` | 2 | 22 |
| `composables` | 1 | 9 |
| `lib` | 4 | 16 |
| `lib/api` | 2 | 52 |
| `router` | 1 | 31 |
| `stores` | 3 | 66 |
| `views` | 17 | 294 |
| `views/admin` | 2 | 8 |

Per file, slowest first. Count and elapsed time come from:

```
jq -r '.testResults[] | [(.name|sub(".*/web/src/";"")), (.assertionResults|length), ((.endTime-.startTime)|floor)] | @tsv' BASE | sort -k3 -nr
```

Columns: **M** uses `vi.mock` · **P** creates a Pinia · **A** mounts with `attachTo` · **R** real router · **T** fake timers · **F** replaces `fetch` (`=` assignment, `s` `vi.stubGlobal`). Marks come from `grep -rln` over `src/**/*.test.ts` for `vi.mock(`, `createPinia`, `attachTo`, `createMemoryHistory`, `useFakeTimers`, and `globalThis.fetch =` or `stubGlobal('fetch'`.

| File (the `__tests__/` segment is omitted) | Tests | ms | M | P | A | R | T | F |
|---|---|---|---|---|---|---|---|---|
| `views/MembersView.test.ts` | 32 | 2502 | M | P | A | | | |
| `components/watchlist/AddItemDialog.test.ts` | 12 | 2117 | M | P | A | | | |
| `views/CveDetailView.test.ts` | 39 | 1978 | M | P | | | | |
| `views/GroupsView.test.ts` | 24 | 1445 | M | P | A | | | |
| `views/WatchlistListView.test.ts` | 21 | 1348 | M | P | A | | | |
| `views/WatchlistDetailView.test.ts` | 24 | 1216 | M | P | A | | | |
| `components/settings/GroupMembersDialog.test.ts` | 12 | 979 | M | P | A | | | |
| `components/settings/GroupDialog.test.ts` | 11 | 941 | M | P | A | | | |
| `components/account/MfaSettingsCard.test.ts` | 11 | 909 | M | P | A | | | |
| `components/cve/CveFixStatus.test.ts` | 45 | 811 | | | | | | |
| `components/watchlist/CreateWatchlistDialog.test.ts` | 10 | 805 | M | P | A | | | |
| `components/settings/InviteMemberDialog.test.ts` | 9 | 728 | M | P | A | | | |
| `views/CveSearchView.test.ts` | 24 | 667 | M | P | | | | |
| `views/LoginView.test.ts` | 39 | 632 | M | P | | | | |
| `views/FeedStatusView.test.ts` | 13 | 545 | M | | | | | |
| `views/CveSearchView.routing.test.ts` | 6 | 474 | M | P | | R | | |
| `views/RegisterView.test.ts` | 19 | 402 | M | P | | | | |
| `views/ResetPasswordView.test.ts` | 12 | 398 | M | P | | | T | s |
| `components/AppSidebar.test.ts` | 13 | 385 | M | P | | | | |
| `views/InvitationView.test.ts` | 13 | 283 | M | P | | | | |
| `components/auth/MfaChallengeStep.test.ts` | 13 | 283 | M | P | A | | | |
| `components/cve/CveResultsTable.test.ts` | 18 | 268 | M | | | | | |
| `components/cve/CveSourceComparison.test.ts` | 9 | 263 | M | | | | | |
| `lib/api/client.test.ts` | 48 | 205 | | | | | T | = |
| `views/admin/AdminOrgsView.test.ts` | 4 | 174 | M | P | | | | |
| `components/cve/CveSearchFilters.test.ts` | 11 | 128 | M | | | | | |
| `views/ForgotPasswordView.test.ts` | 9 | 126 | M | P | | | | s |
| `components/mfa/MfaEnrollment.test.ts` | 8 | 120 | M | P | | | | |
| `components/account/ChangePasswordCard.test.ts` | 4 | 104 | M | P | | | | |
| `components/auth/ForcedPasswordStep.test.ts` | 6 | 102 | M | P | A | | | |
| `views/CreateOrgView.test.ts` | 6 | 91 | M | P | | | | |
| `views/VerifyEmailView.test.ts` | 9 | 89 | M | P | | | | s |
| `views/admin/AdminSystemView.test.ts` | 4 | 73 | M | | | | | = |
| `components/auth/MfaEnrollStep.test.ts` | 4 | 67 | M | P | A | | | |
| `components/mfa/RecoveryCodesDisplay.test.ts` | 5 | 56 | | | | | | |
| `components/ErrorAlert.test.ts` | 6 | 50 | | | | | | |
| `router/guards.test.ts` | 31 | 46 | M | P | | R | | |
| `components/cve/CveScoreCard.test.ts` | 10 | 45 | | | | | | |
| `views/NotFoundView.test.ts` | 3 | 44 | M | | | | | |
| `views/AccountView.test.ts` | 1 | 32 | M | P | | | | |
| `stores/auth-client-responses.test.ts` | 21 | 25 | | P | | | | = |
| `components/OrgSuspendedBanner.test.ts` | 3 | 23 | M | P | | | | |
| `stores/auth.test.ts` | 25 | 17 | M | P | | | | |
| `lib/dates.test.ts` | 3 | 17 | | | | | | |
| `stores/auth-sign-in.test.ts` | 20 | 16 | M | P | | | | |
| `composables/usePagination.test.ts` | 9 | 5 | | | | | | |
| `lib/api/problems.test.ts` | 4 | 2 | | | | | | |
| `lib/utils.test.ts` | 5 | 2 | | | | | | |
| `lib/password.test.ts` | 4 | 1 | | | | | | |
| `lib/feedLogStatus.test.ts` | 4 | 1 | | | | | | |

Totals: 38 files use `vi.mock`, 33 create a Pinia, 13 use `attachTo`, 2 use a real router, 2 use fake timers, 6 replace `fetch`.

The "ms" column is test execution only. It excludes the import and environment time of each file, which is where most of the suite's time is.

## 2. Time

Summed over workers in the baseline run: transform 37.55 s, import 158.61 s, tests 22.13 s, environment 176.95 s. Wall-clock 17.95 s on 24 logical CPUs (`nproc`).

The slowest tests. Three of the eight are the first test in their file; the others are probably the first render of a particular dialog (an inference, not measured):

```
jq -r '.testResults[] | .name as $f | .assertionResults[] | [(.duration|floor), ($f|sub(".*/web/src/";"")), .fullName] | @tsv' BASE | sort -nr | head
```

| ms | File | Test |
|---|---|---|
| 462 | `AddItemDialog.test.ts` | AddItemDialog renders item type selector |
| 433 | `CveDetailView.test.ts` | CveDetailView header displays the CVE ID as page title |
| 392 | `MfaSettingsCard.test.ts` | MfaSettingsCard removes a method after password confirmation |
| 386 | `WatchlistDetailView.test.ts` | WatchlistDetailView add item flow clicking Add Item opens dialog |
| 362 | `MembersView.test.ts` | MembersView rendering with data renders page title and subtitle |
| 290 | `MembersView.test.ts` | MembersView remove member flow calls DELETE on confirmation and removes from list |
| 276 | `GroupMembersDialog.test.ts` | GroupMembersDialog loading state shows loading indicator while fetching members |
| 269 | `AddItemDialog.test.ts` | AddItemDialog posts the canonical name of the selected ecosystem |

No test waits a material time on a real timer (`lib/api/client.test.ts:470` awaits one zero-delay timer). The long waits in `lib/api/client.test.ts` and `ResetPasswordView.test.ts` run under fake timers.

### Environment cost

Both `vitest.config.ts` and `vite.config.ts` select jsdom for every file. Six files never touch the DOM: `composables/usePagination`, `lib/dates`, `lib/feedLogStatus`, `lib/password`, `lib/utils`, `lib/api/problems` (29 tests). One before-and-after pair on those files only:

```
npx vitest run <the six files> --environment jsdom   # RUNS/env-jsdom.log
npx vitest run <the six files> --environment node    # RUNS/env-node.log
```

| Environment | Tests passed | Wall-clock | Summed environment time |
|---|---|---|---|
| jsdom | 29 | 6.35 s | 29.29 s |
| node | 29 | 1.01 s | 0.002 s |

In a full run these files share about two dozen workers, so the full-suite gain will be much smaller than 5 s. From the baseline average (176.95 s / 50 files) it is about 21 worker-seconds, roughly 1 s of wall-clock. That second figure is an estimate, not a measurement.

A seventh file, `stores/auth-client-responses.test.ts`, also passes under node (21 of 21, `RUNS/env-node-auth-client.log`); its saving was not timed as a pair. `client.test.ts` needs `window.location`, `guards.test.ts` needs `document`, and the other store specs use `localStorage`.

### Import cost

One run of one slow file with Vitest's import breakdown:

```
npx vitest run src/views/__tests__/MembersView.test.ts --experimental.importDurations.print --experimental.importDurations.limit 25   # RUNS/import-members.log
```

Import took 5.77 s. `node_modules/reka-ui/dist/index.js` alone took 2.97 s of it (self time). The next largest single module was the `components/ui/dialog` index at 0.71 s. `lucide-vue-next` loaded as one CommonJS file in 0.05 s in this sample.

This is one file on a host that was also running other work, so the absolute figures are high. It does show that one third-party barrel dominates the import time of a component spec. How many of the 50 files pay it, and what pre-bundling saves, is not yet measured.

The full run made for section 6 took 56 s, against 17.95 s in the baseline. A Codex review was running on the host at the time, so the cause is not established.

## 3. Shared setup and helpers

```
grep -rhoE "^(export )?(async )?function [A-Za-z0-9_]+|^\s+(async )?function [A-Za-z0-9_]+" --include='*.test.ts' src \
  | sed -E 's/^\s+//; s/^export //; s/^async //' | sort | uniq -c | sort -rn
grep -rl "name: 'RouterLink'" --include='*.test.ts' src | wc -l      # 24
grep -rl "has_password: " --include='*.test.ts' src | wc -l          # 10 files, 38 lines
```

| What repeats | Where | Proposed home |
|---|---|---|
| The `RouterLink` stub object inside `vi.mock('vue-router', …)` | 24 files (the mock itself is in 25) | a plain exported object, imported inside each file's own async mock factory |
| Teleported-dialog DOM helpers: `findTestId` (8 definitions), `setInputValue` with the native value setter (5), `getInput` (5), `clickTestId` (5), `bodyText` (4), `cleanupPortals` (3) | the watchlist and settings dialog specs and the four list and detail views | one DOM helper module |
| reka-ui pointer-capture polyfill | `MembersView.test.ts`, `AddItemDialog.test.ts` | the same module; the two event sequences stay where they are because they differ |
| CVE list item builder, identical | `CveSearchView.test.ts:40-57`, `CveSearchView.routing.test.ts:23-40`, `CveResultsTable.test.ts:21-39` (different description only) | typed builder module |
| Signed-in user and org membership literals | 10 files; `guards.test.ts` alone holds 16 of the 38 lines | typed `makeUser` / `makeOrg` builders with explicit role and flags |
| Group, member, watchlist and watchlist-item builders | pairs of `GroupDialog`/`GroupsView`, `GroupMembersDialog`/`MembersView`, `AddItemDialog`/`WatchlistDetailView` | typed builder module |
| `MfaEnrollment` stub component | `MfaSettingsCard.test.ts:26-33`, `MfaEnrollStep.test.ts:19-26` | same builder or stub module |
| `ok()` / `problem()` client-result builders | `auth-sign-in.test.ts:33-43`, `MfaEnrollment.test.ts:30-40` | typed builder module |

**Is a shared setup file warranted? No.** `setupFiles` is unset today. A setup file runs before all 50 files, including the node-environment ones, and the only candidates are two lines of Pinia creation (explicit and readable where they are) and automatic unmounting (three files need it, see section 6). Helpers should be imported where they are used.

**Where helpers can live:** files directly in `src/__tests__/` are included by `tsconfig.vitest.json` (`src/**/__tests__/*`), excluded from the app build by `tsconfig.app.json`, and not collected as tests (`include` is `src/**/*.{test,spec}.{ts,tsx}`).

**Where sharing would be a mistake:** the `vi.mock` calls themselves (hoisted per file; route state, spies and client exports differ), the real-router search spec versus the mocked one, and the store specs that fake client methods versus `auth-client-responses.test.ts`, which drives the real client.

## 4. Mock consistency

### How the files fake things

| Subject | Variants | Count |
|---|---|---|
| API client | module-level `vi.fn` with a delegating factory, `GET: (...args) => mockGET(...args)` | 16 files |
| | factory of `vi.fn()`, then `vi.mocked(client.GET)` | 9 files |
| | `mockResolvedValue` inside the factory (`AdminSystemView`) | 1 file |
| | factory of `vi.fn()` that no test reads (it only keeps the real client out) | 8 files |
| | real client over a replaced `fetch` (`client.test.ts`, `auth-client-responses.test.ts`) | deliberate, not part of the 34 files that mock the client |
| Reset between tests | `vi.clearAllMocks` (keeps queued `mockResolvedValueOnce` values, so files add `mockReset` per mock) | 25 files |
| | `vi.resetAllMocks` | 6 files |
| Router | mocked `vue-router` | 25 files |
| | real memory router | 2 files |

The mocked `useRoute` returns a plain object. A component's `watch` on a route parameter can never fire under it (see section 8).

### Fixtures that differ from the API

The delegating mocks are typed `(...args: unknown[]) => unknown`, so `vue-tsc` checks none of these fixtures against `src/lib/api/schema.d.ts`. Only the CVE builders are typed from the schema.

| Fixture | Difference | Contract |
|---|---|---|
| `MembersView.test.ts:38-47,88-93`, `GroupMembersDialog.test.ts:46-55` | org members and the role PATCH result lack `active`, `scim_exempt` | `MemberEntry`, `PatchMemberResponseBody`; `internal/api/orgs.go` |
| `auth.test.ts` `fetchMe` cases (from line 163) | user lacks `force_password_reset`, `has_password` | `MeOutputBody` |
| `GroupsView.test.ts:80-85`, `MembersView.test.ts:107-112` | seeded user lacks `is_site_admin`, `force_password_reset`, `has_password`, `suspended`, hidden by `as any` | `MeOutputBody`, `OrgEntry` |
| `AdminOrgsView.test.ts:79-87,106,138,162,173` | org rows lack `member_count`, `last_activity_at`; PATCH returns only `suspended_at` where the server returns the organization | `AdminOrgRow`, `AdminOrgResponse`; `internal/api/admin_orgs.go` |
| `auth.test.ts:354-358` | a successful login has no body; the server sends `user_id` and `pending` | the login response; `internal/api/auth.go` |
| `client.test.ts:336-338,365` | retry responses lack required watchlist fields (low: these cases test transport) | `WatchlistEntry` |
| `LoginView.test.ts:58,424,556`, `RegisterView.test.ts:49` | providers lack `registration_mode` | `AuthProvidersOutputBody` |
| `AddItemDialog.test.ts:74-79` | puts the field message in `detail` | the server sends `detail: "validation failed"` with the message in `errors[]` (`internal/api/watchlists.go:589-592`) |
| `CreateWatchlistDialog.test.ts:59-64` | `detail: 'tier limit: max watchlists reached'` | the server sends `watchlist limit reached for current tier` with the tier-limit problem `type`, which the fake omits (`internal/api/watchlists.go:263`) |
| `GroupMembersDialog.test.ts:146`, `WatchlistDetailView.test.ts:192` | simulate a network failure by rejecting the client method | the real client turns a failed `fetch` into a resolved 503 problem (`src/lib/api/client.ts`, `networkErrorMiddleware`) |

A missing `type` on a problem is not drift: ordinary Go problems omit it.

The `validation failed` row also points at product behaviour: `AddItemDialog.vue:130` shows only `detail`, so a user sees "validation failed" without the field message. See section 9, "For Sam".

## 5. Tests that pass with their named behaviour broken

**Mock-only tests: none.** No test asserts only what its own mock returned. The tests that assert a call with the values they supplied (`LoginView`, `RegisterView`, `ResetPasswordView`, `ForgotPasswordView`, `VerifyEmailView` submission tests, and the dialogs' request-body tests) do check that the component reads its input and wires it to the call, so a disconnected handler fails them.

**Tests that pass while the named behaviour is broken: 20.** Method: 22 edits in 12 production files applied together, the 12 affected spec files run, then `git checkout -- src`. Result: 263 of 267 passed (`RUNS/mutants.json`); the four failures were tests that do catch one of the edits. A second run broke only the exploit card: 39 of 39 passed (`RUNS/mutant-exploit.json`). Row 16 is the exception to "shown by mutation", as noted.

| # | File and full test title | What was broken, and the test still passed | Assertion that would catch it |
|---|---|---|---|
| 1 | `CveDetailView.test.ts` · CveDetailView header displays the CVE ID as page title | `<h1>` emptied; the reference URL on the page contains the ID | the `h1` text equals the ID |
| 2 | `CveDetailView.test.ts` · CveDetailView header displays the status badge | badge emptied; the `Published:` date label matches | the header badge's text |
| 3 | `CveDetailView.test.ts` · CveDetailView header displays published and modified dates | both dates replaced by `?`; `2024` is in the CVE ID | the two formatted dates |
| 4 | `CveDetailView.test.ts` · CveDetailView score cards displays KEV status | KEV card stuck on "No"; the Exploit card supplies "Yes" | the KEV card's value |
| 5 | `CveDetailView.test.ts` · CveDetailView score cards shows exploit availability | Exploit card stuck on "No"; only the label is checked | the Exploit card's value |
| 6 | `CveDetailView.test.ts` · CveDetailView score cards displays CVSS score | CVSS card shows `?`; `9.8` is in the source JSON | the CVSS card's value |
| 7 | `CveResultsTable.test.ts` · CveResultsTable rendering truncates long descriptions | description not rendered at all | the cell holds a shortened prefix |
| 8 | `CveResultsTable.test.ts` · CveResultsTable date formatting formats the modified date | date replaced by `?`; `2024` is in the CVE ID | the formatted date |
| 9 | `WatchlistListView.test.ts` · WatchlistListView rendering with data truncates long descriptions | description not rendered at all | the cell holds a shortened prefix |
| 10 | `FeedStatusView.test.ts` · FeedStatusView shows healthy badge for feeds with zero failures | healthy and failing swapped | the badge in that feed's row, if the component is kept (WEB-10) |
| 11 | `FeedStatusView.test.ts` · FeedStatusView shows failing badge for feeds with consecutive failures | healthy and failing swapped | the same |
| 12 | `MembersView.test.ts` · MembersView rendering with data shows role badges for each member | every badge reads "owner" | the four badge texts |
| 13 | `MembersView.test.ts` · MembersView role change error handling reverts role display and shows error when PATCH fails | the failed role applied to the row | the row's role after the failure |
| 14 | `client.test.ts` · org-access middleware reports nothing for other 403 problems or routes outside an org | every org 403 reported as a suspension. The test calls `onResponse` without `onRequest`, so the middleware returns at the missing request number before it reads the problem (`src/lib/api/client.ts`, `orgAccessMiddleware`) | run it through the file's own `startRequest` helper |
| 15 | `guards.test.ts` · route guards title guard sets document title for multi-word route names | name formatting in `titleGuard` replaced by a constant; every route these tests resolve has `meta.title` (`src/router/index.ts`), so that code never runs | call `titleGuard` with a route that has no `meta.title` |
| 16 | `guards.test.ts` · route guards title guard sets fallback title when route has no name | not mutated, by reading the code: navigates to `/login`, which has a name and a title | call `titleGuard` with neither |
| 17 | `MfaEnrollment.test.ts` · MfaEnrollment authenticator app restarts setup with a new QR code when the enrollment expired | the first QR code kept after restart; both setup responses carry the same URI | a different URI, and a different image `src` |
| 18 | `CveSearchFilters.test.ts` · CveSearchFilters events emits search on Enter key in search input | Enter swallowed on the input; the test submits the form directly | dispatch a cancelable Enter `keydown`, assert it is not default-prevented, keep the submit assertion. jsdom does no implicit form submission, so triggering Enter alone proves nothing |
| 19 | `CveSearchFilters.test.ts` · CveSearchFilters rendering renders severity filter options | every severity option except "All" removed | the option values |
| 20 | `CveScoreCard.test.ts` · CveScoreCard severity coloring uses default styling when no severity provided | default styled red | the class is `text-foreground` |

Row 14 matters most: no test in `client.test.ts`, the only spec that directly exercises this handler, failed when every org-scoped 403 was reported as a suspension. A tier-limit refusal could then raise the "organization is suspended" banner with those tests green. The mutation runs covered the affected specs, not the whole suite.

Date assertions (rows 3 and 8) must allow for the local time zone: both views format with `toLocaleDateString` and no fixed zone.

These tests still cover other behaviour; each misses the behaviour its title names. None is deleted or rewritten here.

### Tests that call component internals

These go through `wrapper.vm`, so a broken template binding would pass them. This is read from the code, not shown by mutation.

`grep -rn "wrapper\.vm\|\.vm as any" --include='*.test.ts' src` (excluding `$emit`): 8 sites.

- `MembersView.test.ts`: "calls PATCH when role is changed", "reverts role display and shows error when PATCH fails" (`vm.changeRole`).
- `GroupMembersDialog.test.ts`: "shows available org members not already in group" (`vm.availableMembers`), "calls POST to add a member and updates the list" (`vm.addMember`).
- `InviteMemberDialog.test.ts`: both "role options limited by currentUserRole" tests (`vm.availableRoles`).
- `AddItemDialog.test.ts`: the `selectEcosystem` helper (`vm.selectEcosystem`). The same file also drives the real select (`openEcosystemSelect`), so a real interaction is possible.
- `CveDetailView.test.ts`: the stale-response test (`vm.fetchCve`).

## 6. Hygiene

The full run (`npx vitest run --reporter=default --reporter=json`, `RUNS/full.log`) passed 696 of 696 and printed no Vue warning, stderr block or unhandled rejection. Test files run in separate workers, so the items below can only affect later tests in the same file.

| Item | Where |
|---|---|
| `window.location` replaced and never restored; later tests in the file run against the copy | `LoginView.test.ts:282-294,310-322` |
| `vi.stubGlobal('fetch', mockFetch)` never restored, and `mockFetch` is never used (dead setup) | `ForgotPasswordView.test.ts:31-32`, `ResetPasswordView.test.ts:32-33`, `VerifyEmailView.test.ts:32-33` |
| `navigator.clipboard`, `URL.createObjectURL` and `URL.revokeObjectURL` replaced, not restored | `RecoveryCodesDisplay.test.ts:15,53` |
| Mounted into `document.body` and never unmounted (the body is cleared by hand) | `MfaSettingsCard`, `ForcedPasswordStep`, `MfaEnrollStep`; `MfaChallengeStep` unmounts in one test only |
| `afterEach` used without import (works through `globals: true`) | `ResetPasswordView.test.ts:48` |
| `mockNoteChanged` is not reset between tests, so an earlier test's call satisfies `toHaveBeenCalledWith('org-1')`. With the notification skipped for the admin's own org, all 4 tests passed (`RUNS/mutant-adminorgs.log`) | `AdminOrgsView.test.ts:97-102,171` |

The `globalThis.fetch` replacements in `client.test.ts` and `AdminSystemView.test.ts` are restored. `process.env.TZ` changes in the three date specs are restored.

## 7. Duplicates

**No pair of tests has identical inputs, assertions and code path. No deletion is proposed.** Bodies that match textually (the loading-state tests of two views, the cancel tests of two sign-in steps) mount different components.

Some tests assert a strict subset of a neighbour with the same arrange code, for example `MembersView.test.ts` "shows remove button for admin on non-owner members" against "has accessible labels on remove member button". That is not the campaign's bar for deletion.

Blocks that are one `it.each` table: the seven CSRF method cases (`client.test.ts:18-82`), the four severity colours (`CveScoreCard.test.ts`), invite and new-group button visibility by role (`MembersView.test.ts`, `GroupsView.test.ts`), invitation error statuses (`InvitationView.test.ts`), and the four `feedLogBadgeVariant` cases. Folding them would save lines only and would rename cases, so it is not proposed.

## 8. Coverage of testing-pitfalls section 12

`dev/testing-pitfalls.md` section 12 lists the frontend bug classes these tests exist to catch. This is a record; adding coverage is outside the campaign.

| Item | Covered by | Gaps |
|---|---|---|
| Error states, not blank pages | error-state tests in `MembersView`, `GroupsView`, `WatchlistListView`, `WatchlistDetailView`, `CveDetailView`, `CveSearchView`, `GroupMembersDialog`, `MfaSettingsCard`, `InvitationView` (and `FeedStatusView`, which nothing renders) | no spec at all for the admin audit log, dashboard, deliveries, feeds and users views; `AdminOrgsView` has no load-failure test |
| Mutation error feedback | member remove, role change and invitation cancel; group delete; watchlist delete and rename; item add and delete; watchlist and org create; registration; logout; MFA and password flows | none for `GroupDialog` save, `InviteMemberDialog` send, `GroupMembersDialog` add or remove, `FeedStatusView` run, `AdminOrgsView` suspend |
| Stale data on route parameter change | query changes on the search view (`CveSearchView.routing.test.ts`); stale-response ordering on the CVE view | **no test changes a route parameter.** With the `watch(cveId, …)` in `CveDetailView.vue:164` disabled, all 39 tests passed. `InvitationView.vue:25` has the same kind of watch, untested by inspection (not mutated). This is the bug the section records for `CveDetailView` |
| Org switch cache invalidation | `MembersView`, `GroupsView`, `WatchlistListView` assert the refetch arguments; `WatchlistDetailView` asserts the redirect | the three refetch tests never assert that the previous org's rows are gone |
| Refresh deduplication | `client.test.ts` "refresh across tabs" | none found |
| Request body on retry | `client.test.ts` "retry of a request with a body after a token refresh" | none found |
| Non-2xx bodies | `AdminSystemView` (503), `auth-client-responses` (empty bodies) | none found |

## 9. Findings

Ranked by cost: measured wall-clock first, then likely wall-clock, then tests that miss their behaviour, then repeated code.

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| WEB-2 | performance | 6.35 s → 1.01 s for the six files alone; about 21 worker-seconds, roughly 1 s wall, per full run (estimate) | section 2, "Environment cost" | a `// @vitest-environment node` line in six files, plus `auth-client-responses.test.ts` | seven files | low: a later DOM use fails loudly |
| WEB-1 | performance | `reka-ui`'s index took 2.97 s of 5.77 s import in one measured spec; suite gain not measured | section 2, "Import cost" | measure `test.deps.optimizer.client` with `enabled: true` (without it Vitest ignores `include`) and `include: ['reka-ui']`; adopt only if the gain exceeds timing noise | `vitest.config.ts` | the bundled copy may behave differently; a cold cache pays the pre-bundling, possibly on targeted runs too |
| WEB-3 | cannot-fail | 20 tests | section 5 | strengthen each assertion as tabled. **Recommended**, after a decision: the campaign does not let a child session rewrite these unasked | 10 spec files | a stronger assertion may expose a product bug |
| WEB-10 | redundancy | 19 tests and 2 spec files for components no user can reach | `src/router/index.ts:126` loads `AdminFeedsView.vue`; no source file imports `FeedStatusView.vue` or `ErrorAlert.vue` | decision for Sam: delete each component with its spec in a separate change (production code, outside this campaign), or keep | 2 components, 2 specs | deleting a component someone meant to wire up |
| WEB-4 | coverage gap (§12) | the route-parameter watches can be deleted with the suite green | section 8 | one real-router case each for `CveDetailView` and `InvitationView`; outside the campaign's scope unless approved | two spec files | none |
| WEB-5 | helper | 24 copies of the `RouterLink` stub; about 30 repeated DOM-helper definitions; CVE, user, org, group, member and watchlist builders repeated | section 3 | helper modules in `src/__tests__/` | about 30 spec files, 3 new modules | a helper can hide what a test arranges; keep values that matter explicit at the call site |
| WEB-6 | inconsistency | 10 fixture groups differ from the API, none type-checked | section 4 | typed builders catch missing and misnamed fields; message text, `errors[]` placement and rejected-versus-503 need separate fixture corrections | same files as WEB-5 | correcting a message string changes test input; assertions stay equally strict |
| WEB-7 | hygiene | 6 items, one of which hides a broken notification; no visible output | section 6 | restore `window.location`, delete the dead `fetch` stubs, restore clipboard and URL stubs, unmount, import `afterEach`, reset `mockNoteChanged` | 10 spec files | low |
| WEB-8 | inconsistency | two client-mock styles, two reset calls, two ways to fake a network failure | section 4 | no wholesale change; fix only where a file is already being edited | none | — |
| WEB-9 | redundancy | table-shaped blocks | section 7 | not proposed | none | — |

### For Sam

- **Product behaviour, not fixed here:** the add-item dialog shows only a problem's `detail`, and the server's validation problems put the field message in `errors[]` (`internal/api/watchlists.go:589-592`, `src/components/watchlist/AddItemDialog.vue:130`). A user sees "validation failed". `CreateWatchlistDialog.vue:80` reads `detail` the same way.
- **Tests that pass with their named behaviour broken:** the 20 in section 5. None asserts only its own mock. Recommendation: allow strengthening them in PR 2.
- **Unused components:** `FeedStatusView.vue` and `ErrorAlert.vue` (WEB-10). Recommendation: delete them with their specs in a separate change; until decided, PR 2 leaves both specs alone.
- **Proposed deletions of duplicate tests:** none.

## Proposed fix units

Two PRs with no file in common. Both keep all 696 test names.

| PR | Covers | Files | Gate beyond the campaign's |
|---|---|---|---|
| 1. Vitest runtime | WEB-2, WEB-1 | `vitest.config.ts`, the seven specs moved to node | measured separately: current config; WEB-2 alone; WEB-2 plus WEB-1 with a cold and a warm cache; one small node spec and one `reka-ui` dialog spec. Drop WEB-1 if the gain is within noise or a Select, portal or dialog interaction changes |
| 2. Shared test support and hygiene | WEB-5, WEB-6, WEB-7, and WEB-3 if approved | new modules in `src/__tests__/`, the other spec files that adopt them | one break test per new helper; for each strengthened assertion, the failing output against its mutation; fixtures, helpers, assertions and hygiene in separate commits |

No new `internal/testutil` helper is needed.
