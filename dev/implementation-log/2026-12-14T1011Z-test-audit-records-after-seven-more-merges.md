# Test-audit records after PRs #397, #398, #399, #401, #402, #403 and #404

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Findings state | `dev/test-suite-audits/2026-12-14/FINDINGS.md` | Seven PRs marked merged: the corpus template adopted in `internal/alert` (#398) and `internal/api` (#397), store setup errors and clock-independent timestamps (#399), test databases closing their handles (#401), the notify mail tests on the shared sink (#402), guards in the DSL table runners (#403); the clone-strategy experiment's first result |
| Decision record | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | D8: the clone-strategy experiment and what follows from it. A new section for Sam, "Product behaviour noticed while fixing tests", with four items |
| Held files | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 3 | The agent-access session's PR #386 merged (its files released) and PR #395 opened |

No code or test changed in this commit. PR #404 (the message body in the SMTP readers) also merged; it is a helper addition with no finding of its own and is recorded under D8.

## Key implementation decisions

- **Merged by the orchestrator after its own checks** (10:00 to 10:12 UTC): #399 (`2e8fea11`), #398 (`861e80dc`), #402 (`edfe6854`), #397 (`58efbcbc`), #401 (`8aac8a16`), #403 (`833f6ddc`), #404 (`82cdb048`). For each: the code diff read, the case comparison re-run on its logs, the break and race logs read, and the green CI run matched to the head commit. That makes thirty-four fix PRs.
- **PR #397 merged on a head that contained `dev` with PR #386,** because both edit `internal/api/openapi_security_test.go` (different regions) and the agreement with the agent-access session was that the second to land merges `dev` first.
- **PR #401 changes a fixture every database test uses,** so its evidence is the CI run across all eleven jobs, not named tests.
- **Exceptions to the named-tests rule were granted to the `infra` session** for the clone-strategy experiment: four whole-package runs each of `internal/store`, `internal/api` and `internal/alert`, interleaved, announced to the orchestrator and to the fan-out session. The question (does a faster clone change a package's wall time) cannot be answered with named tests.
- **Two requirements the orchestrator had set for the API mail unit were wrong and were withdrawn** after that session's Astra plan review: production mail has no To header to assert, and the database stores only a token's hash, so a link cannot be rebuilt from it. Both are in the new section for Sam where they are product behaviour.

## Quality checks

Documentation only: no test or lint run for this commit.

Full suite: not run since `36c52358`.
