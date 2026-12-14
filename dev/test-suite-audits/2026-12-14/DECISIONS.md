# Test-suite audit, 2026-12-14: decision log

Decisions made during the audit of the default test run (`go test ./...` and the Vitest suite), its fix plans and its fix PRs. The orchestrator session and its Astra collaborator (`codex-collab` session `cvert-testaudit-orch`, `gpt-6.3-astra`, high effort) made them together unless an entry says otherwise. Format precedent: `docs/perf-audits/DECISIONS.md` (the production-code performance audit's decision log). Each entry gives the decision, the alternatives, the reason, and what Sam needs to rule on it.

Campaign rules: `CAMPAIGN.md` in this directory. Findings: `FINDINGS.md`.

## Flagged for Sam

Items that the orchestrator and Astra could not agree on, proposed test deletions, tests that assert only their own fake, and product-defect fixes merged for later review. Newest first.

_None yet._

## Decisions

### D1. Coordination with other sessions on the host (2026-12-14)

**Decision.** Before any test run, the orchestrator messaged the two laserfiche-cli-mcp orchestrators ("Integration test coverage audit across .NET and Go MCP", "Unit test suite audit and fixes") and the CVErt-Ops session "Define and enforce org suspension". Agreed rules offered to all three: nobody runs `docker desktop restart` without messaging the others first, and each session announces a full-suite or timing-sensitive run before it starts.

**Alternatives.** Run without coordination and treat every Docker failure as noise. Rejected: a Docker restart kills the other sessions' containers, and timings taken during another session's full run are not usable.

**State of other work on `dev` at the start.** Open PRs to `dev`: three Dependabot bumps (#321 `doyensec/safeurl`, #322 oxlint, #323 `golang-jwt/jwt`), one old docs PR (#108). PR #324 (org suspension decided at the event write), which changed test files in `internal/alert`, `internal/api`, `internal/store` and `migrations`, merged while the audit was being scoped, so the audit baseline is `origin/dev` at `36c52358`.

**Replies (2026-12-14, about 06:47 UTC).** Both laserfiche orchestrators accepted the rules as written. Neither campaign uses Docker. The unit-test orchestrator had CPU-heavy runs in the same half hour as this campaign's Go baseline (a contract suite, a 30 s `go test`, a 6-minute pytest run), which is recorded with the baseline timings. The org-suspension coordinator agreed on Docker restarts and run announcements, and its child session "Make orphan recovery track fan-out per event" sent the list of files its next change will touch: test files in `internal/store`, `internal/alert`, `internal/notify`, `migrations` and three in `internal/api`, plus the pitfalls documents. The list is in `CAMPAIGN.md` section 3. No campaign session changes those files until that work is on `dev`, which will hold back some `store-data` and `alert-notify` fix units.

### D2. Five child sessions, one per file-disjoint area (2026-12-14)

**Decision.** Five persistent child sessions own the audit and the later fixes for one area each: `api` (`internal/api`), `store-data` (store, migrations, merge, ingest, feeds), `alert-notify` (alert, notify, workers and the small leaf packages), `infra` (`internal/testutil`, the Compose test, the CI workflow, shared helpers) and `web` (Vitest). Four run on Opus 5.5 at high effort, `web` on Sonnet 5.5 at high effort. Each has its own Astra session. Only `infra` changes `internal/testutil`. The area table is in `README.md`.

**Alternatives.** Split `internal/api` between two sessions: rejected with Astra, because its tests share HTTP and authentication fixtures (`internal/api/auth_test.go`), so two owners would collide in the same helper files. One session per package: rejected, it exceeds the cap of eight agents. Separate audit sessions and fix sessions: rejected, because the desktop app cannot start a session in a turn that another session's message triggered, so every session had to start in the first turn, and a fix session would have had to learn again what the audit session already knew.

**Why.** File-disjoint areas let PRs land in any order. One owner for `internal/testutil` prevents five sessions from adding five versions of the same helper.

**Budget.** Sam's cap is eight agents at once, counting Claude sessions and Codex turns in flight. Orchestrator plus five children leaves two Codex turns in flight. The rule in `CAMPAIGN.md` section 5 is a convention (`codex-collab list` before each turn), not an enforced lock. The `web` session is closed when its bounded work is done.

### D3. Depth of the Vitest audit (2026-12-14)

**Decision.** Full inventory of all 50 files. Fixes limited to one or two PRs: shared setup helpers, measured environment cost (every file runs in jsdom, including pure-utility files), tests shown to assert only their own mock (reported to Sam, not rewritten), and provably identical duplicates.

**Why.** The whole suite took 17.95 s in the baseline run (696 tests; Vitest's own split, summed over workers: environment 176.95 s, import 158.61 s, transform 37.55 s, tests 22.13 s). It is about 5% of the default run's wall-clock, so a deep rewrite cannot pay for itself. The per-file environment and import cost is larger than the tests, so that is where a saving could be. Astra agreed and added teardown hygiene (global `fetch` replaced and not restored) to the inventory.

**Alternatives.** Skip Vitest: rejected, Sam put it in scope and the mock-only question applies to it. Audit it as deeply as the Go suite: rejected on cost.

### D4. What is measured, and what the measurements can show (2026-12-14)

**Decision.** The baseline is one `go test -json` run per package, one package at a time, without `-race`, on `origin/dev` at `36c52358`. The same method is used after each wave of merges for the affected packages, so before and after are comparable package by package. The single full `go test ./... -p 2` run at the end of the campaign is a correctness gate. Its wall-clock is recorded and is not compared with the per-package baseline.

**Alternative, from Astra.** Take a full `-p 2` baseline before any fix so that the final run has a matching "before". Not adopted: it costs one more full-suite run on a shared host, and the campaign's claims are per package and per test, which the serial runs already support. If Sam wants a whole-suite before-and-after figure, the comparison available is against the 189 to 384 s range recorded on 2026-11-03 (`dev/implementation-log/2026-11-03T0747Z-*`), which was taken under different load.

**CI.** Run history holds only `-race` runs, so the incremental cost of `-race` in CI cannot be measured from it. The audit reports job durations and does not propose removing `-race`. Two recent successful runs (2026-11-18 on `main`, 2026-12-09): API shards about 4 to 4.5 minutes each, Store shards 1.5 to 3 minutes, `Test: Other` 5 to 6 minutes, Web under 2 minutes. `Test: Other` is the critical path.

### D5. Merge gate for PRs to `dev` in this campaign (2026-12-14)

**Decision.** A fix PR merges on targeted runs of the affected tests plus the criteria in `CAMPAIGN.md` section 10. The full suite is not run per PR.

**Conflict noted by Astra.** The project `CLAUDE.md` says to run `go test ./... -count=1 -timeout=600s` on a branch before merging it to `dev`. Sam's instructions for this campaign set a different gate (targeted tests per PR, the affected packages once on `dev` after each wave, one full run at the end), and his global rules on test runs say the same. The campaign follows Sam's instructions for the campaign. The compensating checks are the per-wave package runs on `dev` and the final full run.
