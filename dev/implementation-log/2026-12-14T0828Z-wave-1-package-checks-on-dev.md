# Wave 1 package checks on dev; candidate-cap change deferred

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Wave 1 check | `dev/test-suite-audits/2026-12-14/wave-1-timings.md`, `README.md` | Eight packages run once each on `dev` after fix PRs #345 to #362: all pass. The document states why the package times are not a before-and-after measurement and lists each PR's own timing pair |
| Candidate-cap change deferred | `DECISIONS.md` ("Part of the campaign cannot finish until the fan-out change merges") | The other session's third task started at about 08:16 UTC, before the change was begun; it now waits for that session's PR. No code was written |
| Findings states | `FINDINGS.md`, `DECISIONS.md` | The root-cause row (PR #353), the worker rows (#359), the check row (#362) and the route-parameter ruling (#361) marked merged with results |
| Held files | `CAMPAIGN.md` (section 3) | The files the agent-access session announced for its follow-up PR |
| Method notes | `docs/design/test-suite-audit-method.md` (section 8) | Two more observations: one whole-package run on a shared host is not a measurement; a fast test does not make a package fast when something else sets the package's time |

No code or test changed.

## Key implementation decisions

- **Package times are reported as indicative only.** `cmd/cvert-ops` ran 2.2 times faster than its baseline with no change to its tests, and `internal/merge` 41 % slower with no change at all. The evidence for each saving is the PR's own pair of runs.
- **Wave 2 will be measured with pairs.** After the `t.Parallel` PRs for the corpus-seeding tests merge, each affected package is run twice in a row.
- **The alert session's order was changed** to the parallel corpus tests first (190 s of serial seeding in the baseline), then the SMTP dial timeout; the cap change keeps only its plan and plan review until the other session's PR merges.
- **The Vitest session may put the dialog fix's shared lines in `web/src/lib/api/problems.ts`** with a spec, instead of copying them into two dialogs; decided by the orchestrator for Sam's review.

## Gotchas

- `test-targeted cases ... | grep -P` fails in Git Bash ("-P supports only unibyte and UTF-8 locales"), and the closed pipe makes the tool end with `OSError: [Errno 22]`. Write the listing to a file and search it with `grep $'\tskip'`.
- `internal/worker` starts a Postgres container although most of its tests need none; that start is the package's whole time.

## Quality checks

- `test-targeted go --whole-package`, one package at a time, announced to the other sessions on the host first: `internal/testutil` 30 cases, `internal/merge` 351, `internal/worker` 29, `cmd/cvert-ops` 85, `internal/store` 774 (at `49caa068`); `internal/check` 959, `internal/alert` 276, `internal/api` 2,088 with one skip the baseline also had (at `a6734155`). All PASS. No lint run: no code changed in this commit.

Full suite: not run since `36c52358`.
