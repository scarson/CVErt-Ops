# Inventory and findings for the Vitest suite

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-0b5099`
> **Campaign:** test-suite audit, `web` area

## What was built

`dev/test-suite-audits/2026-12-14/inventory-web-vitest.md`: per-file inventory, timing, shared-setup and fixture drift, the tests that pass while the behaviour they name is broken, and two proposed fix units. No test or production file changed.

## Gotchas discovered

- **Assertions on whole-page text are satisfied by unrelated content.** `toContain('2024')` matches a CVE ID, `toContain('Published')` a date label, `toContain('9.8')` a source's raw JSON. Breaking the production code and rerunning is the only reliable check: two tests suspected from reading did catch the break.
- **A mocked `useRoute` cannot test a route-parameter watch.** It returns a plain object, so the watch never fires. Disabling `CveDetailView`'s watch left all 39 tests passing.
- **In the one spec measured, about half the import time was `reka-ui`'s index**, not the icon library (`lucide-vue-next` loads as one CommonJS file).
- **A spec can cover a component nothing renders.** `FeedStatusView.vue` has 13 tests and no route. `/admin/feeds` loads `AdminFeedsView.vue`, which has none. Check the router or importers before counting a view as covered.
- **A mock not reset in `beforeEach` lets an earlier test satisfy a later `toHaveBeenCalledWith`.** Vitest's `clearMocks` is off by default.

## Quality checks

- **Tests:** full Vitest suite 696 of 696 passed once, with no warnings. Mutation runs: 263 of 267, then 39 of 39, then 4 of 4 for `AdminOrgsView`, with production files restored by `git checkout`.
- **Lint and type-check:** not run. Only documentation changed.
- **Go:** not built or tested. No Go file changed.
