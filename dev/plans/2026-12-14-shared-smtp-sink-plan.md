# Shared SMTP Sink (`SharedSMTP`) Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Give email tests one Inbucket SMTP sink per test binary, with a private mailbox per test and the Inbucket readers in `testutil`, so tests stop starting a container each and no test needs to send to the host's port 1025.

**Architecture:** `internal/testutil` gains a second lazily started, binary-wide container next to the Postgres cluster: `SharedSMTP(t)` starts Inbucket once (owner-labelled, error-returning start outside any test, terminated at once if it fails partway), caches the result or the error, and `Run` terminates it, also in a binary that never started Postgres. `(*TestSMTP).NewMailbox(t)` returns an address whose local part is unique, which is also the Inbucket mailbox name, and the readers `ListMessages`, `WaitForMessages` and `Message` are methods on that `Mailbox`. `NewTestSMTP` stays until its callers have moved; callers outside `internal/testutil` move in their own sessions' PRs.

**Tech Stack:** Go 1.27, testcontainers-go `modules/inbucket` (image `inbucket/inbucket:sha-2d409bb`, already used by `NewTestSMTP`), Inbucket's REST API v1, `net/smtp` from the standard library for the helper's own tests, the campaign runner `test-targeted`.

**Campaign context:** test-suite audit of 2026-12-14, area `infra`, the shared SMTP sink unit, ordered third by the orchestrator's decision D8 (`dev/test-suite-audits/2026-12-14/DECISIONS.md`). Finding INFRA-6, upgraded by the api session's request: `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 7, row "One SMTP sink per binary with per-test mailboxes" (authoritative design; this plan implements it). The reason is hermeticity first and cost second: 14 `internal/api` password-reset tests configure `SMTPPort: 1025` (`internal/api/auth_password_reset_test.go:34,416,528`), which is the host's port, so they fail delivery or send real mail into a developer's Mailpit; and 5 tests start one Inbucket container each. **Sequencing with the corpus template unit (PR #377):** both change `internal/testutil/postgres.go` (`Run`, and #377 extracts `sharedCluster`). This branch was cut from `origin/dev` before #377 merged; merge `origin/dev` into it after #377 merges and before Phase 1 (Task 0.1).

---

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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-smtp-sink` cut from `origin/dev` at `e10ac0eb`; waits for PR #377 to merge (see Campaign context).

All phases ship in one PR. A phase's banner records its commit on the feature branch when the phase is committed (🚧 with the SHA); it becomes ✅ SHIPPED, with the merge SHA, when the PR merges. The contract's "reachable on the default branch" check applies from that point.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 0 — Base and baseline | ⬜ Not started | — | — |
| 1 — Mailbox and readers | ⬜ Not started | — | — |
| 2 — One container per binary | ⬜ Not started | — | — |
| 3 — PR | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

---

## Rules for every task

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (sections 9 and 16) and CLAUDE.md "Testing"
Follow TDD: write failing test → implement → verify green. Cover the
error paths and edge cases as you write the tests — that is part of
writing them, not a separate audit afterwards.
```

```
BEFORE marking this task complete:
1. Review tests against dev/testing-pitfalls.md
2. Run tests and confirm green
If any test assertion races, flakes, or fails nondeterministically, the
fix is deterministic synchronization (waiting for an observable condition
with a deadline) — NOT assertion removal or weakening. If synchronization
cannot make the assertion pass reliably, STOP and raise it to the
orchestrator. Do not ship a weaker test.
```

Campaign rules (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, binding):

- Run tests only through the runner, by name: `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/testutil --run <Name>... --label infra-smtp-<what> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra`. Never `go test` directly on a container-backed package; never `--db no`; never `--whole-package`.
- Change only `internal/testutil` and this unit's docs. Do not change `internal/notify` or `internal/api`: the alert-notify and api sessions adopt the helper in their own PRs after this merges. `dev/testing-pitfalls.md` is held by another session.
- Every commit has its own `dev/implementation-log/` entry. One plain git command per Bash call. `golangci-lint run --allow-parallel-runners ./internal/testutil/...` before the PR.
- CI on the PR must finish with every job passing before it merges (orchestrator's decision D9); `internal/testutil` runs in the "Test: Other" job, on Linux with `-race`.

Do NOT, anywhere in this unit:

- call `t.Fatal`, `t.Cleanup` or anything else on a `testing.T` inside the SMTP `sync.Once`;
- terminate the shared container from a test's cleanup (only `Run` does);
- remove or change `NewTestSMTP` (its callers are other sessions');
- add a dependency (`net/smtp` and `net/http` are the standard library; `modules/inbucket` is already required).

---

## Phase 0 — Base and baseline

**Execution Status:** ⬜ NOT STARTED

### Task 0.1: Current base, case set before any change

1. After PR #377 has merged: `git fetch origin dev`, then merge `origin/dev` into this branch. Confirm `internal/testutil/corpus.go` is present and `sharedCluster` exists in `postgres.go`. If #377 is still open, stop here and wait. If it closed unmerged, confirm `corpus.go` is absent from `dev`, then continue on `dev` as it is and record that in Deviations.
2. Run every top-level test of `internal/testutil` except `TestRyuk_ReapsOrphanedContainers` (list with `go test -list '.*' ./internal/testutil`), label `infra-smtp-before`; record the log path and `test-targeted cases --log <log> --status` for the PR.

No commit.

---

## Phase 1 — Mailbox and readers

**Execution Status:** ⬜ NOT STARTED

### Task 1.1: `Mailbox`, `NewMailbox`, and the Inbucket readers

**Files:**
- Modify: `internal/testutil/smtp.go`
- Create: `internal/testutil/smtp_test.go` (`package testutil`)

Design:

```go
// Mailbox is one test's private Inbucket mailbox: Address receives mail, and
// the readers below read it.
type Mailbox struct {
	Address string // <Name>@cvert-ops.test
	Name    string // the address's local part, which Inbucket names the mailbox by
	webURL  string
}

// NewMailbox returns a mailbox no other call has returned, in this or any
// earlier run: its local part is "mbx" plus 16 random hex digits.
func (s *TestSMTP) NewMailbox(t *testing.T) Mailbox

// InboxMessage is a message summary from Inbucket's list API.
type InboxMessage struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// InboxMessageDetail is one message from Inbucket's get API.
type InboxMessageDetail struct {
	ID      string              `json:"id"`
	Subject string              `json:"subject"`
	Headers map[string][]string `json:"header"`
}

func (m Mailbox) ListMessages(t *testing.T) []InboxMessage              // no waiting
func (m Mailbox) WaitForMessages(t *testing.T, n int) []InboxMessage    // at least n, 10 s deadline
func (m Mailbox) Message(t *testing.T, id string) InboxMessageDetail
```

- The local part is lower-case hex, because Inbucket lower-cases mailbox names. `NewMailbox` builds it with `crypto/rand` (as `cloneDB` names databases) and calls `t.Helper()`; it never touches the container.
- The readers use `http.NewRequestWithContext` with a 5 s per-request timeout, check the status code (200; Inbucket returns 200 and `[]` for an empty mailbox) and `t.Fatalf` with the mailbox name on any error. Their bodies are the error-returning functions `listMessages(ctx, webURL, name) ([]InboxMessage, error)`, `waitForMessages(ctx, webURL, name, n, deadline time.Duration) ([]InboxMessage, error)` and `fetchMessage(ctx, webURL, name, id) (InboxMessageDetail, error)`, so the deadline path is testable without a fake `testing.T`.
- **Verify the JSON field names before writing the structs.** `internal/notify/email_test.go:115-119` decodes the detail's headers from `"headers"`; Inbucket's v1 API documents `header`. Write the `TestMailbox_MessageHasHeaders` test below first; if the detail decodes no headers under one name, the other is right. Record the result in Discoveries; if notify's field name is wrong, its header-injection check (`email_test.go:91-94`) iterates an empty map and proves nothing: report that to the orchestrator for the alert-notify session, do not fix it here.
- `waitForMessages` polls every 100 ms until `len >= n` or the deadline, then returns an error naming the mailbox, the wanted and the seen count. 10 s, not notify's 3 s: the container is shared by every parallel test in the binary.

Tests (each `t.Parallel()`, each on `NewTestSMTP(t)` in this task, switched to `SharedSMTP(t)` in Task 2.1; mail sent with `net/smtp.SendMail` to `smtp.Host:smtp.Port`, no auth, a fixed `From`):

- `TestNewMailbox_UniqueLowerCaseLocalParts`: 200 calls give 200 distinct names; each `Address` is `Name + "@cvert-ops.test"`, each `Name` matches `^mbx[0-9a-f]{16}$`. (No container needed; `NewMailbox` on a `&TestSMTP{}`.)
- `TestMailbox_ReceivesOnlyItsOwnMail`: mailboxes A and B; send one message to A with subject S; `A.WaitForMessages(t, 1)` has one message with subject S; then `B.ListMessages(t)` is empty.
- `TestMailbox_NamedByLocalPart`: send to `<A.Name>@other.test` (same local part, another domain); A receives it. This pins the naming the uniqueness argument rests on; if it fails, the mailbox naming is not by local part and the domain must also be unique per call: STOP and revise the design.
- `TestMailbox_MessageHasHeaders`: send a message with an extra header `X-Cvert-Test: 1`; `A.Message(t, id)` has subject S and its `Headers` has `X-Cvert-Test` (case-insensitive key match).
- `TestWaitForMessages_ReportsTimeout`: `waitForMessages` on an empty mailbox with a 300 ms deadline returns an error naming the mailbox and "0"; it took at least the deadline.

Commit: `test(testutil): per-test SMTP mailboxes and Inbucket readers`, with its log entry.

---

## Phase 2 — One container per binary

**Execution Status:** ⬜ NOT STARTED

### Task 2.1: `SharedSMTP` and `Run`

**Files:**
- Modify: `internal/testutil/smtp.go`, `internal/testutil/postgres.go` (`Run`)
- Modify: `internal/testutil/smtp_test.go`

Design:

```go
var (
	smtpOnce   sync.Once
	sharedSink *smtpSink // nil until started; Run terminates it
	smtpErr    error
)

// smtpSink is the binary's Inbucket container and its connection details.
type smtpSink struct {
	ctr  *inbucket.InbucketContainer
	info *TestSMTP
}

// SharedSMTP returns the test binary's Inbucket SMTP sink, starting it on first
// use. Every caller gets the same server; give each test its own Mailbox. The
// container is terminated by Run, so the package's TestMain must call Run.
func SharedSMTP(t *testing.T) *TestSMTP

// startSMTP starts an owner-labelled Inbucket container. A container that was
// created but did not become ready, or whose connection details cannot be read,
// is terminated before the error is returned.
func startSMTP(ctx context.Context, opts ...testcontainers.ContainerCustomizer) (*smtpSink, error)

// closeSharedContainers terminates the shared Postgres cluster and the shared
// SMTP sink, each if it was started. Run calls it after the tests.
func closeSharedContainers(c *cluster, s *smtpSink)
```

- `SharedSMTP`: `checkRunner()` first (as `sharedCluster`), then `smtpOnce.Do(func() { sharedSink, smtpErr = startSMTP(context.Background()) })`, then `t.Fatalf` on `smtpErr`, else return `sharedSink.info`. No `t` inside the Once. A failed start is cached: every later caller fails with the same error, as the cluster does.
- `startSMTP` gets the owner label from `OwnerOption()` (`owner.go:52`, the no-`t` form the cluster uses), not `ownedContainer(t)`. It reuses `NewTestSMTP`'s parsing of `SmtpConnection` and `WebInterface`; extract that into `smtpInfo(ctx, ctr) (*TestSMTP, error)` and have `NewTestSMTP` call it too, so the parsing exists once. A termination error during cleanup of a failed start goes to stderr, as in `startCluster` (`postgres.go`, the branch after `tcpostgres.Run` fails).
- `Run` becomes: `runActive.Store(true); code := m.Run(); closeSharedContainers(shared, sharedSink); return code`. `closeSharedContainers` closes `c` if non-nil and terminates `s.ctr` if non-nil, each independently, reporting a termination error on stderr. This is what makes a binary that only ever used SMTP clean up.
- Update `Run`'s doc comment to say it terminates the shared Postgres container and the shared SMTP sink, if started, and the `CLAUDE.md`-referenced requirement that a package calling `NewTestDB` or `SharedSMTP` needs `TestMain` with `Run`.

Tests:

- Switch Task 1.1's four container tests to `SharedSMTP(t)`.
- `TestSharedSMTP_OneServerPerBinary`: two calls return the same `*TestSMTP` (pointer equality), and the same `Host`, `Port`, `WebURL`.
- `TestStartSMTP_RemovesContainerThatFailsToStart`: the shape of `TestStartCluster_RemovesContainerThatFailsToStart` (`postgres_test.go`): `startSMTP` with a `cvert-ops.test.case=<uuid>` label and a wait strategy that never succeeds, 5 s timeout; it returns an error, and no container with the label remains.
- `TestCloseSharedContainers_TerminatesSMTPWithoutCluster`: start a private sink with `startSMTP(ctx, <marker label>)`; `closeSharedContainers(nil, sink)`; no container with the marker label remains (listed as in the test above). This is the "binary that never started Postgres" case.
- `TestCheckRunner_RequiresRun` already covers the `Run` precondition `SharedSMTP` shares.

Break tests (required; quote the failing line in the PR, restore with `git checkout -- <file>`):
1. In `closeSharedContainers`, skip the SMTP termination: `TestCloseSharedContainers_TerminatesSMTPWithoutCluster` fails.
2. In `NewMailbox`, use a fixed name: `TestNewMailbox_UniqueLowerCaseLocalParts` and `TestMailbox_ReceivesOnlyItsOwnMail` fail (the latter because B now holds A's message).

Commit: `test(testutil): one SMTP sink per test binary`, with its log entry.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: can any path leave an Inbucket container running after Run
returns, or let two tests read each other's mail?). Run further rounds
only while the previous round produced material findings.
```

---

## Phase 3 — PR

**Execution Status:** ⬜ NOT STARTED

### Task 3.1: After-run, lint, PR

1. Run the Phase 0 list plus every new test, label `infra-smtp-after`; `test-targeted diff-cases --before <Phase 0 log> --after <this log>`: only additions.
2. `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
3. PR to `dev` titled `test(testutil): one SMTP sink per test binary with per-test mailboxes`. Body: runner STATUS lines and log paths, the case-set diff, both break tests with their failing lines, the header field-name finding, the Astra review rounds, the expected adopters (`internal/notify` 2 tests, with the moved readers replacing `email_test.go:108-166`; `internal/api` 3 `NewTestSMTP` callers and the 14 password-reset tests on port 1025, each moving to `SharedSMTP` and its own `Mailbox`; registration and resend send the same subject, so a resend test records the first message ID and requires a new one; forgot-password sends asynchronously, so it waits), "Full suite: not run".
4. Wait for CI on the final head through the app's PR monitor; every job must pass. Update this plan's Execution Status (separate commit), then send the orchestrator one line with the head SHA and the CI result.
