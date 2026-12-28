# Wave 2 package checks on dev, and records after PRs #377, #379 and #380

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Wave 2 record | `dev/test-suite-audits/2026-12-14/wave-2-timings.md` (new), `README.md` (index entry) | Fifteen packages run on `dev` after the second wave of merges, all passing; four of them twice in a row, with the other work on the host recorded beside each run |
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | The corpus template (PR #377), the small-package unit (PR #379) and the closed-port helper (PR #380) marked merged; a new row for a header-injection check that cannot fail |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PRs #382 and #385 and its agent-guide slice, with the agreement on `openapi_security_test.go` |

No code or test changed in this commit.

## Key implementation decisions

- **Merged by the orchestrator after its own checks:** PR #379 at 09:04 UTC (`6efecd6b`), PR #380 at 09:09 UTC (`51b98ff5`), PR #377 at 09:11 UTC (`36bd16ed`). For each: the code diff read (for #377 the whole of `corpus.go`, the `postgres.go` and `seedcorpus.go` diffs and `corpus_test.go`, then the changes made after its Astra review), `test-targeted diff-cases` re-run on its logs, the break and race logs read, and the green CI run matched to the head commit.
- **PR #377 was held until one file left it.** It changed a line of `dev/testing-pitfalls.md`, which the fan-out-per-event work holds. The `infra` session restored the file; the sentence waits in its handoff.
- **The four large packages ran twice each, shortest first,** so that a cut-off of the ten-minute command limit would fall in the last pair. It did not: the eight runs took 9 min 57 s.
- **Eleven more packages ran once each afterwards,** because the first set covered only the four packages named in `wave-1-timings.md`, and PRs #372, #375, #377, #379 and #380 had changed others. The second set ran at `36bd16ed`, which contains all of them.
- **A request to edit three lines in held files was declined** (PR #380's review asked for a trailing colon in three SMTP dial assertions in `worker_test.go` and `resolution_test.go`). It is a precision gain, recorded as deferred until the files are released.
- **A new finding was assigned, not fixed by its finder:** the `infra` session found that a header-injection check in `internal/notify/email_test.go` decodes the wrong JSON field and iterates an empty map. The orchestrator read the code, confirmed it, and assigned it to the `alert-notify` session.

## Quality checks

- **Tests:** `test-targeted go --whole-package` on `dev`, one process at a time, no `-race`. At `048574ec`: `internal/merge` 351 cases, `internal/store` 774, `internal/api` 2,116 (one skip, as in the baseline), `internal/alert` 276; each run twice, all PASS. At `36bd16ed`: `internal/feed/redhat` 43, `msrc` 18, `ghsa` 66, `epss` 52 (three skips, the tests that always skip), `internal/ai` 40, `internal/secure` 20, `internal/audit` 29, `internal/retention` 14, `cmd/cvert-ops` 85, `internal/notify` 448, `internal/testutil` 62; all PASS. Logs: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-2\`.
- **Lint:** not run; documentation only.

Full suite: not run since `36c52358`.
