# Fix-status section: code review follow-ups

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Follows:** `2026-12-11T1237Z-fix-status-on-cve-detail-page.md` (the "Fix status by distribution" section) and `2026-12-11T1243Z-cve-sources-request-that-throws.md` (the same thrown-request fix for the sources fetch)

## What was built

| Change | Files | Description |
|---|---|---|
| Shared calendar-date formatter | `web/src/lib/dates.ts`, `web/src/lib/__tests__/dates.test.ts` | `formatCalendarDate` formats a `YYYY-MM-DD` date or a date-time as `Dec 10, 2021` by its UTC day. `CveDetailView.vue` (KEV dates) and `CveFixStatus.vue` (fix dates) import it in place of their own copies. The page's other `formatDate` copies, which use local time, are unchanged. |
| Status tally in the collapsed summary | `web/src/components/cve/CveFixStatus.vue` | Each line reads, for example, `Debian: 4 releases (1 affected, no fix; 3 fixed)`: counts of the releases' statuses, labelled with the lowercased status labels, worst first in the order the API uses to pick a release status. The separator is a semicolon because the label "affected, no fix" contains a comma. |
| Thrown fix-status request | `web/src/views/CveDetailView.vue` | `fetchFixStatus` runs in `try`/`catch`/`finally` with the `fetchId` guard on every path; a throw shows "Fix status could not be loaded." and ends loading. |
| Grouping | `CveFixStatus.vue` | Releases are grouped with a `Map` keyed by distribution, in first-appearance order, so the result does not depend on the API keeping one distribution's releases adjacent. |
| Badge colours | `CveFixStatus.vue` | Will not fix and out of support now use `destructive` (no fix is coming), with affected and fix deferred; under investigation uses `outline`; the fixed and not-affected statuses keep `secondary`. Text labels are unchanged. |
| Toggle accessibility | `CveFixStatus.vue` | The summary and the release list sit in one region with an id from Vue's `useId()`; the toggle has `aria-controls` set to that id, beside `aria-expanded`. |
| Date comment | `CveFixStatus.vue` | States that first-seen instants are shown by their UTC day, like advisory dates. |

## Quality checks

- **Red runs:** before the changes, `dates.test.ts` failed to import `@/lib/dates`; the component tests for the will-not-fix, out-of-support and under-investigation badges, non-adjacent grouping, the tally, `aria-controls`, and the summary lines failed; the view test `shows a quiet error when the fix-status request throws` failed. The new test for a `first_seen` fix with no date (shows "date unknown") passed before any change: the component already handled it, and the test pins it.
- `npx vitest run src/lib/__tests__/dates.test.ts src/components/cve/__tests__/CveFixStatus.test.ts src/views/__tests__/CveDetailView.test.ts`: 85 tests pass.
- `npm run lint` (0 warnings, 0 errors), `npm run type-check`, and `npm run test:unit` (47 files, 617 tests, no Vue warnings) pass.
