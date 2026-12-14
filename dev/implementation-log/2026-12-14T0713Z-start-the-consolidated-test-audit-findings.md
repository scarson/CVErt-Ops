# Start the consolidated test-audit findings

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Consolidated findings, first version | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Findings of the `web` and `alert-notify` inventories ranked across packages by baseline wall-clock, then tests that cannot fail, duplicated code and inconsistencies, each with its fix unit and state. The `api`, `store-data` and `infra` rows are added when those inventories merge |
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Sam's rulings on three Vitest items (delete two unused components, add route-parameter tests, product defect fix goes ahead); five proposed production changes that only make tests cheaper or quieter, flagged for him; the decision on the Vitest fix units |
| Claimed files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The `internal/api` test files in the open PRs #331 and #332 of the API contract fixes |

No code or test changed.

## Key implementation decisions

- **Fix units are assigned per area as each inventory merges**, not after all five are in. Areas share no files, so the only cross-area dependency is on new `internal/testutil` helpers, and units that need one are held.
- **The findings file ranks and assigns; it does not repeat evidence.** Each row names the inventory finding it comes from.

## Gotchas discovered

- **Three other sessions are changing test files the campaign wants.** The fan-out-per-event work and two API contract PRs hold most of `internal/alert`'s and `internal/notify`'s large test files and eight in `internal/api`. Four of the five largest savings wait for them.
- **Times written into a document from memory drift.** Several "about 07:20 UTC" stamps were ahead of the clock and were corrected against `date -u` before the commit.

## Quality checks

- **Tests:** none run (documents only).
- **golangci-lint:** not run (no Go file changed).
