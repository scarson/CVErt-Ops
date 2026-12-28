# Test-suite audit, `infra` area — handoff

> **Date:** 2026-12-14. **Author:** the `infra` child session of the test-suite audit (session name "ta-infra", worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-infra-e3d524`).
> **Campaign rules (binding):** `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` on `dev`, newer copy in the orchestrator's worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3\dev\test-suite-audits\2026-12-14\CAMPAIGN.md`. Orchestrator session id `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` ("Test suite audit and performance plan"); it assigns fix units, merges PRs, and decides while Sam is away overnight.

## Headline state (observed 2026-12-14 08:14Z; later updates stamped in each entry)

- **Update 10:52Z (current; the entries below it are history).**
  - **Merged to `dev`, with every CI job passing:**
    - #377: corpus template, `NewCorpusDB`.
    - #389: shared SMTP sink, `SharedSMTP` and `NewMailbox`.
    - #401: `NewTestDB` closes its store handles, merged at `8aac8a16`.
    - #404: `Mailbox.Message` returns the body.
    - #410: FILE_COPY experiment recorded, not adopted (docs).
    - #413: six store-level `TestDB` helpers, merged at `7437522b`.

    Their plans' banners read ✅ SHIPPED, except #401's: that update is on #418's branch (commit `1dca591c`) and lands when #418 merges. #404 and #410 had no plan.
  - **Open:**
    - **#418, `MockOIDC` options and `NewMockGoogle`.** Head `e12a84a7`, PR review round 1 applied, CI pending; the orchestrator has the ready line. The api session asked to be told when it merges, so it can move its 12 Google-fake callers. The orchestrator passes that on.
    - **The fixture-client PR.** Branch `claude/test-audit-fixture-client`: `newFixtureClient` exported as `NewFixtureClient`, which also carries this handoff update. It was being opened.
  - **Remaining queue,** after the orchestrator's re-order in D8:
    1. Unit 6, the bulk CVE builder. It is deferred, because its consumers sit in files the fan-out work holds.
    2. testutil's own container tests (INFRA-26, INFRA-12).
    3. The CI unit, last. Re-scope it against the merged workflow (#355); the orchestrator wants a few lines first on what is still worth changing.
    4. The deferred `testing-pitfalls.md` bullet, below.
  - **Findings handed to other sessions:**
    - For alert-notify, through the orchestrator: notify's header-injection check decodes the wrong field (fixed in #393).
    - For the api session: two background writes can outlast cleanup, `internal/api/middleware_auth.go:153-157` and the SCIM audit fixture.
  - **Measurements:** the FILE_COPY numbers are in `inventory-db-lifecycle.md` section 4. The api logs (`*-infra-u5-api-*`) stay where they are; the orchestrator cites them in its wave 3 record.

- **Update 09:24Z:**
  - **Corpus template.** PR #377 merged at `36bd16ed` (09:11:46Z) with all 11 CI checks passing, and its plan banners read ✅ SHIPPED. The orchestrator, not this session, tells the alert, API and store sessions that `NewCorpusDB` exists.
  - **SMTP sink.** It is implemented on `claude/test-audit-smtp-sink`. PR #389 (https://github.com/scarson/CVErt-Ops/pull/389) was open against `dev` at head `e40ae759`. Its plan, `dev/plans/2026-12-14-shared-smtp-sink-plan.md`, was reviewed in 3 rounds (Astra turns 11–13). The after-run had 74 cases with only additions, and all 7 break tests failed as intended.
  - **In flight.** Astra PR review round 1 (turn 14, brief `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\infra-turn-014.md`) and the PR's CI were both running.
  - **Reported to the orchestrator.** `internal/notify/email_test.go:118` decodes Inbucket headers from `headers`, but the field is `header`, so that test's Bcc check is vacuous. It belongs to the alert-notify session.

- **Update 08:53Z:** unit 3 (corpus template) is implemented and PR #377 (https://github.com/scarson/CVErt-Ops/pull/377) was open against `dev`, branch `claude/test-audit-corpus-template` with `origin/dev` (`e10ac0eb`) merged in; code commits `bec05df0`, `ce3f5c2b`, `b37b04fd`, `6afdd91e`, `580b9334`, `7e452615`. After-run 61 cases pass, only additions against the baseline; lint 0 issues. The plan review finished after 3 rounds (Astra turns 6–8, "executable as written"). Astra PR review round 1 (turn 9, brief `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\infra-turn-009.md`) was running; reply at `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-infra/turn-009.reply.md`. The orchestrator gets one line once the review settles.
- Worktree branch was `claude/test-audit-corpus-template`, cut from `origin/dev` at `49caa068` (the merge of PR #353). It held two uncommitted-then-committed docs: the unit-3 plan and this handoff.
- PRs by this session, all merged to `dev`: #339 (inventory, 07:28Z), #346 (measurements and helper-request verdicts, 07:48Z), #353 (fix unit 1, SeedCorpus without `t.Setenv`, 08:13:50Z).
- Astra (`codex-collab` session `cvert-testaudit-infra`, `gpt-6.3-astra`, high effort) turn 6 was running since 08:13:22Z: the independent review of the unit-3 plan. Reply path: `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-infra/turn-006.reply.md`. It was launched from a background shell of this session; a successor session will not get its completion notice, so read the reply file (`codex-collab status --name cvert-testaudit-infra` shows whether it ended).
- No temporary instrumentation remains in `internal/testutil` (removed with `git checkout`, never committed).

## What shipped this session

| Artifact | Where |
|---|---|
| Inventory: `internal/testutil` helpers and call sites, duplicates, import cycles, findings INFRA-1 to INFRA-29, helper-request verdicts (section 7), fix-unit order (section 8) | `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` |
| DB lifecycle measurements (5 instrumented runs): container start 4–9 s per binary, migration 1–2 s, FILE_COPY faster under 12 concurrent clones, corpus clone +0.02 s | `dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 4 |
| SeedCorpus cost and the corpus-template design with its property/test table | `dev/test-suite-audits/2026-12-14/inventory-seedcorpus.md` sections 2, 6 |
| CI inventory: durations, critical path, shards, `-race`, timeouts, `go vet` duplication, `-parallel` experiment | `dev/test-suite-audits/2026-12-14/inventory-ci.md` |
| Compose test inventory (no fix) | `dev/test-suite-audits/2026-12-14/inventory-docker.md` |
| Fix unit 1: no `t.Setenv` in `fetchNVDGolden`; `newFixtureClient`/`fixtureTransport` (bound to its own fixture server, strips `apiKey` and `Authorization`); strict parallel `TestSeedCorpus` (8 feeds, 71 CVEs, 21 EPSS, 166 advisories) | `internal/testutil/fixturetransport.go`, `seedcorpus.go`, `seedcorpus_test.go`, `fixturetransport_test.go`; plan `dev/plans/2026-12-14-seedcorpus-without-setenv.md`; log `dev/implementation-log/2026-12-14T0753Z-...` |
| Unit-3 plan (corpus template, `NewCorpusDB`), not yet reviewed | `dev/plans/2026-12-14-corpus-template-plan.md` (committed on `claude/test-audit-corpus-template`) |

## In flight

- **SMTP sink PR #389 (09:24Z).** Apply Astra's review findings on `claude/test-audit-smtp-sink`. The campaign allows 3 rounds; round 1 was turn 14. Every CI job must pass on the final head (orchestrator's decision D9); the app's PR monitor, with Auto-fix on, wakes the session on a failing job. Then send the orchestrator one line with the head SHA and the CI result.
  - **If #389 merged:** record the merge SHA in the SMTP plan's banners. The next unit is item 3 of "Ready to dispatch" (`NewTestDB` closes its two handles).
  - **If it closed unmerged:** check `dev` for `SharedSMTP` in `internal/testutil/smtp.go` before redoing anything.

- **Unit 3 PR #377, update 09:00Z.** The orchestrator's review (at `ec381153`) accepted the design and asked to take `dev/testing-pitfalls.md` out of the PR (done) and to record the adoption notes (plan, Phase 5, "Adopting `NewCorpusDB`"; done). Astra rounds 1 and 2 (turns 9, 10) found it mergeable, and their findings are applied. What remains: green CI on the final head, then one ready line to the orchestrator with the head SHA. The orchestrator, not this session, tells the alert, API and store sessions once it merges. A PR that changes Go code now merges only with every CI job passing (orchestrator's decision D9, `CAMPAIGN.md` section 10).
- **Unit 3 PR #377 review (08:53Z).** Round 1 of up to 3 (turn 9) was running. Apply valid findings on the branch (runner-only reruns of affected tests, a log entry per commit), then send the orchestrator one line. If #377 merged, record the merge SHA in the plan's banners (✅ SHIPPED) and move to the shared SMTP sink. If it closed unmerged, check `dev` for `internal/testutil/corpus.go` before redoing anything.
- **Unit 3 plan review (done).** Round 3 (turn 8) found the plan executable as written; history below. Update observed 2026-12-14 08:35Z: round 1 (Astra turn 6) returned 11 findings, all applied to the plan in commit "docs(plan): apply review round 1 to the corpus template plan" on `claude/test-audit-corpus-template`. Round 2 (turn 7, brief `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\infra-turn-007.md`) was running, reply at `C:/Users/Sam/.local/state/codex-collab/cvert-testaudit-infra/turn-007.reply.md`. Next: read it, apply valid findings, flip the plan's **Plan review** line (✅ COMPLETED or ⚠️, with rounds and date), commit, then execute. Campaign cap: at most 3 Astra rounds per plan or PR; one round remains for the plan.

## Ready to dispatch (the orchestrator's decision D8 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`, received 08:25Z)

1. **Corpus template** — execute `dev/plans/2026-12-14-corpus-template-plan.md` on `claude/test-audit-corpus-template` after its review. One PR to `dev`; send the orchestrator one line when it is ready. Constraints the orchestrator set: no adapter rate-limiter change; strict seed; corpus data only; all seeding handles closed before publishing; template inside the existing owner-labelled container; a clone-privacy proof with a third clone; `dev/testing-pitfalls.md` is claimed by another session, so change only its SeedCorpus cost bullet (plan Task 5.1) or leave it out and say so.
2. **Shared SMTP sink** — decided "build it" (D8): about 200 lines with tests; `SharedSMTP(t)`, per-test `Mailbox` unique by Inbucket local part, `ListMessages`/`WaitForMessages`/`Message` moved from `internal/notify/email_test.go:123-153`, `Run` terminating the SMTP container also when Postgres never started. The reason is hermeticity: 14 api password-reset tests send to host port 1025. Design: `inventory-internal-testutil.md` section 7. Needs its own plan (`writing-plans-enhanced`) and Astra review.
3. **`NewTestDB` closes its two `*sql.DB` handles** (INFRA-25; `inventory-db-lifecycle.md` section 5): register `Close` of both stores' `DB()` after the pool cleanups; test that `Ping` on both returns `sql: database is closed` after the subtest.
4. **`FILE_COPY` clones** (INFRA-29) — only if an experiment shows a gain: repeated, interleaved whole-package runs, with the orchestrator's agreement for whole-package runs, measured separately from item 3.
5. **Bulk CVE builder and timestamp helpers** (the alert/notify request H2, INFRA-27): `IngestCVEs`, `ApplyEPSSScores` (checks every score was stored; the EPSS path drops non-canonical IDs), `SetModifiedCanonical`; design in `inventory-internal-testutil.md` section 7.
6. **Store-level helpers on `TestDB`** (INFRA-5, 7, 8): `CountPendingDeliveries`, `MustCreateAlertRule`, `ReadEncryptionSentinel`, `SetOrgSuspended` (through `AdminPatchOrg`), `MustCreateOrgMember`.
7. **`MockOIDC` options** (INFRA-11 and the api request H3): proposed API in `inventory-internal-testutil.md` section 7; keys independent by default, `WithSharedKey()` opt-in.
8. **testutil's own container tests** (INFRA-26 then INFRA-12; `inventory-internal-testutil.md` section 1): absence only on a classified not-found error; then parallel where the dead-owner container cannot be swept early.
- **Deferred: the `dev/testing-pitfalls.md` §9 cost bullet** (finding INFRA-17). It waits until the fan-out-per-event work's PR, which holds that file, has merged; check `gh pr list --repo scarson/CVErt-Ops --search "fan-out"` or ask the orchestrator. It was taken out of PR #377 at the orchestrator's request. The bullet beginning "Speed matters" becomes exactly: "Speed matters — `SeedCorpus` took about 14 s on a quiet host and was observed at 17.1 and 48.0 s in one measurement run, with contention suspected (`dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 4, `inventory-seedcorpus.md` section 2); a test that only needs the corpus uses `testutil.NewCorpusDB(t)`, a warm serial clone measured at 0.066 s (`inventory-db-lifecycle.md` section 4); hand-crafted fixtures are instant". This is a docs-only PR.
- **Request from PR #375 for a later helper unit:** `internal/feed/epss/golden_test.go` carries its own five-line transport that strips the `apiKey` header, because `newFixtureClient` is unexported. If a unit exports a fixture client from `testutil`, tell the store session (via the orchestrator's linked-session list) so that copy can go.
9. **CI PR** (waits for PR #355 to settle; see Seams) (INFRA-18 remove the four per-shard `go vet` steps and keep `test-other`'s; INFRA-20 `-timeout=10m`; INFRA-22 pin `govulncheck`, verifying the current release by web search first): `.github/workflows/ci.yml` only, after the testutil units; run `actionlint` if installed (do not install; say if missing).

## Not assigned (do not start)

- INFRA-9 (175 raw-SQL CVE inserts against the documented rule): question for Sam via the orchestrator.
- INFRA-21 (`internal/check` 115 s in CI): the `alert-notify` session's.
- The `-parallel` experiment for CI (`inventory-ci.md` section 7): after the corpus units, needs whole-package-run agreement.

## Operational guardrails from this session

- Every test run through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> --run <Name>... --label infra-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra`. Never `go test` on a DB package, never `--db no` (this session broke that once, for a pure test, and disclosed it), never `--whole-package` without the orchestrator.
- Codex: `codex-collab send --name cvert-testaudit-infra --message <file>`; since 08:02Z the `cvert-testaudit-` group takes and releases slots itself. Do not use the old `mkdir` slot directories. Write briefs under `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\` (turn files `infra-turn-00N.md`). Phrase briefs as correctness review; tell it read-only, no DB tests, no docker.
- One PR at a time; hand the orchestrator a ready PR with one line; it merges and runs the package checks on `dev`. Cut each branch from current `origin/dev`.
- PR body evidence the campaign requires: runner STATUS lines and log paths, case set before/after (`test-targeted cases`, `diff-cases`), a break test per new helper (restore with `git checkout -- <file>`, quote the failing line), Astra rounds, `golangci-lint run --allow-parallel-runners ./internal/testutil/...`, an implementation-log entry, "Full suite: not run" line.
- Git: one plain command per Bash call; commit and PR messages through `-F`/`--body-file` files in the scratchpad. Do not write reusable helper scripts yourself (toolsmith rule); a one-line inline command is fine.
- Line endings: files written by the tools are LF in a CRLF checkout; `git diff --ignore-cr-at-eol --stat` shows real changes.

## Seams

- Unit 3 depends on unit 1's `newFixtureClient`; it is on `dev` (#353). The plan's Phase 1 converts the fetchers to error-returning functions that `defer srv.Close()`; they must keep calling `newFixtureClient`.
- Other sessions (`alert-notify`, `api`, `store-data`) were told to make their `SeedCorpus` and NVD `GoldenPatch` callers parallel after #353; they will adopt `NewCorpusDB` only after unit 3 merges. Unit 3 must not change callers outside `internal/testutil`.
- The orchestrator's and the inventory's fix-unit numbers differ; this doc names units by what they do.
- **Update 08:52Z: PR #355 had merged** (`7e83f95f` on `dev`), so the "if #355 merged" branch below applies; the orchestrator still decides when the CI unit starts.
- **CI unit waits on PR #355** (from outside the campaign; it changes `.github/workflows/ci.yml` to run CI for pull requests to `dev` and take the Go version from `go.mod`). As of 08:20Z the orchestrator said the CI unit starts from `dev` only after #355 merges or closes, and it will say when that is settled. If #355 merged, the premise "CI runs only for `main`, so nothing on `dev` verifies it" in `inventory-ci.md` no longer holds: re-read the workflow before writing the CI unit, and expect the PR's own checks to verify it. If #355 closed unmerged, confirm its changes are not on `dev` some other way, then proceed as the inventory describes. If still open, do not start the CI unit.
- Codex: at 08:20Z the orchestrator restored the campaign limit to two concurrent `cvert-testaudit-` turns, enforced by `codex-collab` itself.

## Adversarial review of this handoff

- **Round 1, naive fresh agent (2 findings applied):** added the orchestrator session id and where the binding rules live; named units by content instead of numbers.
- **Round 2, recency bias (1):** found the SMTP-sink answer, asked mid-session and never sent; sent it at 08:16Z and recorded it.
- **Round 7, manifest accuracy (1):** the repo line counted the docs commits on the branch, a count the handoff's own commits keep changing; it now says only docs commits sit on top of the base.
- **Round 3, seams (1):** recorded that Astra turn 6 was launched from this session's background shell, so a successor must read the reply file rather than wait for a notice.
- **Round 4, operational guardrails (1):** recorded the codex-collab group rule replacing the `mkdir` slots.
- **Round 5, loss-averse (1):** recorded the `--db no` deviation and that no instrumentation is left in the tree.
- **Round 6, cross-session coordination (session-specific: five sessions sharing Docker, Codex slots and one orchestrator) (1):** recorded that callers in other areas are owned by other sessions and that unit 3 must not touch them.
- **Final full pass:** no further findings.

## Continuation prompt

```
# CVErt-Ops test audit (infra): corpus template unit

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 10:52Z, except where an entry below says otherwise.
   The world may have moved since — finding that it did is the normal case,
   not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed: still as described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win — confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here — decisions, rationale, seams, deferral conditions — still stands.
   State having moved usually means work described as pending has already
   landed; that is not a reason to redo it. If it moved in a way this document
   does not account for — unfamiliar commits, a force-push, someone else's work
   in flight — stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-infra-e3d524 (clone https://github.com/scarson/CVErt-Ops)  branch claude/test-audit-fixture-client  — pushed with this handoff commit
   PR     339, 346, 353, 377, 389, 401, 404, 410, 413 in scarson/CVErt-Ops  — all merged to dev (413 at 7437522b, 10:45:40Z); CI green on 377 onwards (339, 346, 353 merged before CI ran for PRs to dev)
   PR     418 in scarson/CVErt-Ops (MockOIDC options)  — open at 10:52Z, head e12a84a7, review round 1 applied, CI pending
   PR     the fixture-client PR (branch claude/test-audit-fixture-client)  — being opened at 10:52Z
   tree   internal/testutil  — no temporary instrumentation present (break tests restored)

1. Read docs/handoffs/2026-12-14-test-audit-infra-handoff.md in the worktree
   (the "Update 10:52Z" entry is current), then the campaign rules
   (CAMPAIGN.md, path in the handoff).
2. For #418 and the fixture-client PR: if CI is green on the final head and the
   orchestrator has not merged it, send it (session id
   local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52) one line with the head SHA. If a
   PR merged, record its merge SHA in its plan's banners (the fixture-client
   PR has no plan). If a CI job failed, fix it on that branch.
3. Then ask the orchestrator which of the remaining queue comes next (unit 6
   bulk CVE builder, deferred; testutil's container tests; the CI unit,
   re-scoped against the merged workflow), one PR at a time, each from
   current origin/dev.
```
