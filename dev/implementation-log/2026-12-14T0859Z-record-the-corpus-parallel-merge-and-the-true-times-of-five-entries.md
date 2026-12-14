# Record the corpus-parallel merge and the true times of five entries

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-corpus-parallel-plan.md` | Marked shipped: PR #374 merged at `ea6a26b9` after CI passed every job on head `20054da9`. |

## Correction: five entry names carry wrong times

Five entries merged on 2026-12-14 are named with estimated times instead of the time from `date -u`, and three of the names are later than the moment they were written. The files stay as merged; their true times are the UTC commit times of the work they record:

| Entry as named | True time | Commit |
|---|---|---|
| `2026-12-14T0836Z-record-the-api-u4a-pr-review-in-its-plan.md` | 08:35Z | `a99c7ef6` |
| `2026-12-14T0845Z-corpus-seeded-api-tests-run-in-parallel.md` | 08:42Z | `29762bc2` |
| `2026-12-14T0850Z-plan-for-the-corpus-seeded-api-tests-in-parallel.md` | 08:43Z | `7368b1d2` |
| `2026-12-14T0858Z-record-the-api-u4a-pilot-merge-in-its-plan.md` | 08:43Z | `2e3efe2e` |
| `2026-12-14T0912Z-record-the-corpus-parallel-pr-review-in-its-plan.md` | 08:50Z | `20054da9` |

## Quality checks

- Docs only. Commit times from `git log --date=format-local:%H%MZ` with `TZ=UTC`.
