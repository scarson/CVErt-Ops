# Test audit: request-helper adoption in groups_test.go — plan

**Goal:** The ten request helpers of `internal/api/groups_test.go` become one call each to the shared `doAuthed` (`internal/api/testserver_test.go`), with their signatures unchanged, and the file's 23 `newRegisterServer(t, db, "open")` calls (one per test) become `newTestServer(t, db).ts`, whose default config is the same. A separate commit makes `TestDBLockout_FailOpenOnDBError` capture and assert its one expected `ERROR` record. Tests still register and log in over HTTP; no assertion changes. The PR reports the line reduction so the orchestrator can decide whether a second such PR is worth it.

**Architecture:** Test-only: `internal/api/groups_test.go`, plus `internal/api/lockout_test.go` for the fail-open log capture (Phase 1b, its own commit). `doAuthed` sets the `access_token` cookie when the token is non-empty, a JSON content type when the body is non-empty, and `X-Requested-By` on every method but GET and HEAD, which is exactly what each helper sets by hand now.

**Tech Stack:** Go 1.27 `testing`, the campaign runner `test-targeted`.

**Source:** orchestrator decision D10, item 3 (`dev/test-suite-audits/2026-12-14/DECISIONS.md`): one small PR, last in the api queue, starting with `groups_test.go:21-73`; convert a server builder only where its config equals `newTestServer`'s; keep tests that deliberately omit a header; evidence is the case set for the file and the external callers of its helpers, the CSRF break, and a builder-option break wherever config is consolidated.

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.



## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Astra, `gpt-6.3-astra`, cross-model, turn 21): "ready to execute after correcting the builder count, naming the two break witnesses and resolving the temporary-edit hold; no further plan-review round needed"; applied. Phase 1b was added afterwards on the orchestrator's instruction and goes to the PR review
**Overall:** 3/3 phases shipped. PR #426 (https://github.com/scarson/CVErt-Ops/pull/426) merged at `a2b038bb` on 2026-12-14, after CI passed every job on head `8afd1e38`. The orchestrator decided against any further request-helper adoption PR in this campaign (recorded under D10 in `dev/test-suite-audits/2026-12-14/DECISIONS.md`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Helpers and builder on the shared helpers | ✅ Shipped | `11f2636d` | 1,041 → 968 lines; SAME; 2 breaks red; PR #426 merged at `a2b038bb` |
| 1b — Fail-open test captures its log | ✅ Shipped | `864d9ff4` | break red; no uncaptured record; PR #426 merged at `a2b038bb` |
| 2 — Runs, lint, PR | ✅ Shipped | `8afd1e38` | race ×3, lint 0; PR #426 merged at `a2b038bb` |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- Phase 1 Step 4: the breaks were restored with `git checkout -- internal/api/testserver_test.go` (the file had no other change), not the Edit tool. Phase 1b added a third break. Phase 2 Step 1 ran all 37 names, not only `groups_test.go`'s tests. Phase 1b adds one assertion; no existing assertion changed (Astra PR review, turn 22).

### Discoveries
- _None yet._

## Context the executor needs

- **The helpers** (`groups_test.go` at `origin/dev` `7314228e`):
  - `doCreateGroup` (`:22`), `doListGroups` (`:37`), `doGetGroup` (`:49`), `doUpdateGroup` (`:61`), `doUpdateGroupRaw` (`:77`), `doDeleteGroup` (`:91`), `doAddGroupMember` (`:104`), `doListGroupMembers` (`:119`), `doRemoveGroupMember` (`:131`), `doCreateGroupRaw` (`:802`).
  - Each builds its request by hand. It sets `Cookie: access_token=<token>`, `Content-Type: application/json` when it sends a body, and `X-Requested-By: CVErt-Ops` on POST, PATCH and DELETE. It fails the test on a transport error with its own message (`create group: …`).
- **`doAuthed`** (`testserver_test.go`, through `sendAuthed`): the same three headers under the same conditions. Its cookie is set only for a non-empty token, and its content type only for a non-empty body. No current call site passes an empty token deliberately, and every raw payload is non-empty, so the helpers are equivalent for their existing call sites. A token could still be empty after an unexpected login failure, because `cookieValue` returns `""`; that test would then fail on its status, as before. Its failure messages are `build <METHOD> <path> request: …` and `<METHOD> <path>: …`.
- **Callers outside the file** (signatures unchanged, files not changed), in four enclosing tests: `TestAuditIntegration_Groups` (7 calls), `TestRemoveMember_DeletesGroupMemberships` (3), `TestWatchlist_PatchGroupID` (1), `TestWatchlist_GroupMustBelongToOrg` (1).
- **The builder:** `newRegisterServer(t, db, "open")` (`auth_test.go:88-113`) builds a config equal to `newTestServer`'s default: `JWTSecret` `testJWTSecret`, `RegistrationMode` `open`, `Argon2MaxConcurrent` 5, `MFAPendingTokenTTL` 5 minutes, `SSOEncryptionKey` `channelEncryptionKeyHex`, and an empty `JWTSecretPrevious`. Every call in the file discards the `*Server` (`_, ts := …`).
- No test in the file deliberately omits the cookie or the CSRF header (`grep -n 'X-Requested-By\|Cookie' groups_test.go` outside the helpers finds none). Recheck at the branch base.
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `groups_test.go` and `lockout_test.go` first.
  - PR #409 holds `testserver_test.go` and `auth_test.go`. This plan commits neither.
  - Its two breaks edit `testserver_test.go` temporarily. Those edits are never committed and are restored before any commit, so they do not touch #409's change.
  - If #409 merges first, merge `origin/dev` and recheck that `newTestServer`'s default config still equals `newRegisterServer`'s.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs". `codex-collab` takes Codex slots itself; log entry names come from `date -u`; CI must pass every job before the ready line.

## Phase 1 — Helpers and builder on the shared helpers

**Execution Status:** ✅ SHIPPED at `11f2636d` on 2026-12-14 (PR #426 merged at `a2b038bb`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 0: selection and before-run.**
  - Names file `runs/api/api-adopt-names.txt`: every top-level test of `groups_test.go` (23), the four outside enclosing tests above, and the control `TestRoleRecompute_SingleGroup`, 28 names in all. Add the nine `TestDBLockout_*` tests for Phase 1b, 37 in all.
  - Before-run on the branch base (label `api-adopt-before`): PASS. Record the line count with `(git show HEAD:internal/api/groups_test.go).Count` (1,041 physical lines at `origin/dev`).
- [x] **Step 1:** Each helper body becomes `t.Helper()` followed by one `return doAuthed(t, ctx, ts, accessToken, <method>, <path>, <body>)` call.
  - The body is the same `fmt.Sprintf` JSON as now, `rawJSON` for the raw helpers, or `""` for no body.
  - Signatures and doc comments stay. Remove `bytes`, which becomes unused. `io` and `strings` stay, because they are used at `groups_test.go:654,658`. Confirm with `go vet`.
- [x] **Step 2:** Replace each `_, ts := newRegisterServer(t, db, "open")` with `ts := newTestServer(t, db).ts`. Leave any call with another mode or that uses the `*Server`; there are none at the base, so recheck.
- [x] **Step 3: after-run** (label `api-adopt-after`, same names): PASS, and `diff-cases` SAME. Record the reduction from `git diff --numstat <base>...HEAD -- internal/api/groups_test.go`.
- [x] **Step 4: breaks**, each undone and checked with `git diff` (executed: restored with `git checkout -- internal/api/testserver_test.go`; see Deviations):
  - `api-adopt-break-csrf`: in `sendAuthed`, temporarily skip the `X-Requested-By` header. Run `TestCreateGroup_Success` and `TestGetGroup_NotFound`. Expected: the first FAILS with `create group: got 403, want 201` (`groups_test.go:155-158`), and the second, a GET, PASSES.
  - `api-adopt-break-builder`: in `newTestServer`, temporarily set the default `RegistrationMode` to `invite-only`. Run `TestCreateGroup_AsViewer`. Expected: Alice's first-user registration still succeeds (invite-only allows the first user), and Bob's FAILS in `doRegister` with `register: got 403, want 201` (`groups_test.go:194`), showing the test now gets its config from `newTestServer`.
  - Run the two breaks separately.
- [x] **Step 5:** Commit with a log entry. Subject: `test(api): groups_test.go request helpers and server on the shared test helpers`.

## Phase 1b — The fail-open test captures its log

**Execution Status:** ✅ SHIPPED at `864d9ff4` on 2026-12-14 (PR #426 merged at `a2b038bb`)

Added by the orchestrator (2026-12-14), as its own commit. `TestDBLockout_FailOpenOnDBError` (`lockout_test.go`) makes the manager's `Check` log `lockout: get state` at `ERROR` (`lockout.go:54`), and nothing captures it, against the rule that test output is pristine (seen in `api-u11-before.jsonl:78`).

- [x] **Step 1:** At the test's start, call `logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)`. Remove its `t.Parallel()`, because `CaptureDefaultLog` forbids it, and say so in its comment.
  - Give the context a unique attribute: `ctx := logpkg.Enrich(context.Background(), "request_id", t.Name())`.
  - After the existing assertions, `logs.JSONRecords(t, "request_id", t.Name())` must return exactly one record, with `level` `ERROR` and `msg` `lockout: get state`.
  - The whole buffer must hold no other record carrying that `request_id`. That is the same check, exactly one.
- [x] **Step 2: break** (label `api-adopt-break-failopen-log`): temporarily remove the `slog.ErrorContext(ctx, "lockout: get state", …)` call (`lockout.go:54`). The test FAILS on the record count. Restore with `git checkout -- internal/api/lockout.go`.
- [x] **Step 3:** Run the nine `TestDBLockout_*` tests (label `api-adopt-p1b`): PASS. Commit with a log entry. Subject: `test(api): the lockout fail-open test captures and asserts its error log`.

## Phase 2 — Runs, lint, PR

**Execution Status:** ✅ SHIPPED at `8afd1e38` on 2026-12-14 (PR #426 merged at `a2b038bb`)

- [x] **Step 1:** `--count 3 --race` on the 37 names of `api-adopt-names.txt` (label `api-adopt-race3`).
- [x] **Step 2:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [x] **Step 3:** Commit the plan banners with their own log entry, push, and open a PR to `dev` titled `test(api): groups tests use the shared request and server helpers`. The body covers:
  - the line reduction, before and after;
  - runner status lines and log paths;
  - the fail-open log commit, now serial;
  - that the temporary break edits in `testserver_test.go`, held by PR #409, were never committed;
  - the case sets for the file and for the outside callers;
  - the three breaks (CSRF, builder, fail-open log);
  - the race run and lint;
  - that no existing assertion changed (Phase 1b adds one) and the tests still register and log in;
  - the Astra review.

  Then wait for CI with `gh pr checks <n> --watch` in the background, and send the orchestrator the ready line with the head SHA, the CI result and the line reduction.

Do NOT: change an existing assertion (Phase 1b adds one); convert a test to `firstUser`/`user` (the orchestrator did not assign that); touch any other file except the temporary break edits.
