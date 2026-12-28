# Wave 4 package checks on dev

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Wave 4 record | `dev/test-suite-audits/2026-12-14/wave-4-timings.md` (new), `README.md` (index entry) | Five packages run whole on `dev` at `cac4bbbe` after twelve fix PRs: all pass. Case counts against wave 3 |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | PR #419 (MCP endpoint, another session's) merged |

No code or test changed in this commit.

## Key implementation decisions

- **Pass/fail only.** Each package ran once; the repeated timing runs are wave 3's. The wall times are recorded as observations.
- **The case sets were compared with wave 3, not only counted.** `internal/store` is identical by name and status. `internal/api` gained 47 cases, all from other sessions' work, and the comparison found one subtest whose name contains a generated ID and so differs in every run (`internal/api/list_contract_test.go:246`). It was confirmed on two wave 3 runs of identical code and assigned to the `api` session as a small PR.
- **The checkout contains PR #419,** which merged a minute before it. Its three MCP tests ran and passed in the `internal/api` run.

## Quality checks

- **Tests:** `test-targeted go --whole-package`, one process at a time, no `-race`, 11:30:41 to 11:33:26 UTC: `internal/testutil` 100 cases, `internal/merge` 357, `cmd/cvert-ops` 85, `internal/store` 774, `internal/api` 2,218 with one skip as before. All PASS. Logs: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-4\`.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
