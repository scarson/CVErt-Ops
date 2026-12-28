# Delete two components that nothing imports

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-unused`
> **Campaign:** test-suite audit, `web` area

## What was built

`web/src/views/FeedStatusView.vue` and `web/src/components/ErrorAlert.vue` are deleted with their 19 tests. `/admin/feeds` loads `views/admin/AdminFeedsView.vue`, and no source file imported either deleted component. The second `ABOUTME` line of `AdminFeedsView.vue` referred to the deleted view and now describes the file itself.

## Key implementation decisions

- **Approved by Sam on 2026-12-14,** relayed by the campaign orchestrator.
- **`PLAN.md` is not changed here.** One sentence says `FeedStatusView.vue` exists but has no route. Open PR 329 holds `PLAN.md`.

## Gotchas discovered

- **`AdminFeedsView.vue`, the routed feeds page, has no spec.** The 13 deleted feed tests exercised a different component.

## Quality checks

- **Vitest, whole suite:** 696 of 696 before, 677 of 677 after. The case diff is exactly the 19 titles of the two deleted specs.
- **`npm run type-check`, `npm run lint`, `npm run build`:** clean.
- **Go:** not built or tested. No Go file changed.
