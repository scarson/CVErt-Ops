# KEV frontend review fixes: URL cleanup, CISA due date label and wrapping filters

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066). Fixes from the code review of the frontend commit b1aa8455
("feat(web): show KEV ransomware use and KEV dates; filter CVEs on KEV").

## What was built

- `web/src/views/CveSearchView.vue`: on mount the view calls `updateUrl()` before the first
  fetch, so the URL is rewritten (with `router.replace`) from the filters in use. A KEV value
  other than `true`, such as `?in_cisa_kev=false` or `?kev_ransomware_use=yes`, was ignored but
  stayed in the address bar; it is now removed.
- `web/src/views/CveDetailView.vue`: the KEV `dueDate` line reads "CISA due date: <date>".
  The date is the deadline CISA sets for US federal civilian agencies (BOD 22-01), not the
  reader's own deadline, so "Remediation due" was misleading.
- `web/src/components/cve/CveSearchFilters.vue`: the form row wraps (`flex-wrap`), and the search
  box has `min-w-60`. With `flex-1` alone its flex basis is 0, so it would shrink instead of making
  the row wrap.
- Tests: the filters label test checks each checkbox's own `<label>`; a results-table test is
  renamed to "shows a Ransomware label with a descriptive title"; the ABOUTME lines of three test
  files name the KEV coverage.

## Key implementation decisions

- `updateUrl()` on mount also drops any query parameter the view does not use. The view uses
  only `q`, `severity`, `in_cisa_kev` and `kev_ransomware_use`, so nothing it reads is lost.

## Gotchas discovered

- None.

## Quality checks

- New test `CveSearchView > KEV filters > ignores KEV URL values other than true and removes them
  from the URL` failed before the fix (`replace` was never called) and passes after it; it also
  asserts `router.push` is not called. The three KEV date tests failed on the old label before
  the label change.
- The layout change has no unit test: jsdom does no layout, and a test could only check the
  class name.
- `npm run test:unit`: 44 files, 557 tests pass, no stderr output. `npm run lint`: 0 warnings,
  0 errors. `npm run type-check` passes.
