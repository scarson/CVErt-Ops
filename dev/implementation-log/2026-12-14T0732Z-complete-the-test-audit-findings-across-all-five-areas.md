# Complete the test-audit findings across all five areas

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Consolidated findings, all areas | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Adds the `infra` and `store-data` rows. The top row is now the root cause of the largest costs: one `t.Setenv` in the corpus helper makes 19 seeding tests serial, 369 s of the 817 s of package elapsed time |
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Decided: golden feed tests may skip the real rate-limit wait if a unit test pins the production limiter. Open for Sam: raw-SQL CVE rows against the documented rule, three tests that always skip, five store methods with no production caller |
| Claimed files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | Confirmed file lists of the four open API contract pull requests; #331 merged and its two files released |

No code or test changed.

## Key implementation decisions

- **Rank the cause, not only the symptoms.** The first three versions of the ranking listed the seeding tests per package. The `infra` inventory showed they share one cause in `internal/testutil`, so it is ranked above them as rank 0 and fixed first.
- **A golden test may lose incidental coverage only if the coverage is restated on purpose.** The feed golden tests also exercised the production rate limiter by accident; the approval requires a unit test of the limiter configuration.

## Gotchas discovered

- **Three inventories named the same helper three ways** (H1, H-1, "corpus template"). The consolidated list names helpers by what they do, and messages to the helper's owner quote the inventory and finding instead of the number.

## Quality checks

- **Tests:** none run (documents only).
- **golangci-lint:** not run (no Go file changed).
