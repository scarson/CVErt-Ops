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

**Plan review:** ✅ COMPLETED 2026-12-14 — 3 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turn 13: "executable as written")
**Overall:** All phases shipped: PR #389 merged at `ca012670` on 2026-12-14 with every CI job passing. Branch `claude/test-audit-smtp-sink` cut from `origin/dev` at `e10ac0eb`; PR #377 merged at `36bd16ed` (09:11Z) and `origin/dev` was merged into this branch, so Task 0.1 step 1 is done. Review round 1 (Astra, `codex-collab` session `cvert-testaudit-infra` turn 11, 2026-12-14): 2 blocking and 8 smaller findings, all applied in `d90169a4`. Round 2 (turn 12): 8 resolved, 2 partly, plus 3 should-fix and 2 nits (timeout test scheduling, positive `ListMessages` check, failed-start cleanup and owner labels, container-test count, race-free break 5), all applied in `3220085e`; round 3 (turn 13) resolved them.

All phases ship in one PR. A phase's banner records its commit on the feature branch when the phase is committed (🚧 with the SHA); it becomes ✅ SHIPPED, with the merge SHA, when the PR merges. The contract's "reachable on the default branch" check applies from that point.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 0 — Base and baseline | ✅ Done (no commit) | — | dev merged in (`0a257504`); baseline 61 cases, `20261214T091339Z-infra-smtp-before.jsonl` |
| 1 — Mailbox and readers | ✅ Shipped | `8fd5bd9c` | 6 cases pass |
| 2 — One container per binary | ✅ Shipped | `a042f826`, `e33bfdc6` | 16 cases pass; 7 break tests red |
| 3 — PR | ✅ Shipped | `3361deaf` (final head) | after-run 74 cases, only additions; lint 0 issues |

### Deviations
- _None yet._

### Discoveries
- `internal/notify/email_test.go:118` decodes Inbucket headers from `headers`; the field is `header`, so the header-injection loop at `email_test.go:89-94` checks nothing. Shown live by break test 3 (`20261214T091917Z-infra-smtp-break3.jsonl`); reported to the orchestrator for the alert-notify session, not fixed here.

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
- change `NewTestSMTP`'s signature or behaviour (its callers are other sessions'): it keeps one container per call, owner-labelled through `ownedContainer(t)`, and registers termination before it checks the start error (`smtp.go:27-39`). The only change allowed is Task 2.1's move of its connection parsing into `smtpInfo`;
- add a dependency (`net/smtp` and `net/http` are the standard library; `modules/inbucket` is already required).

---

## Phase 0 — Base and baseline

**Execution Status:** ✅ DONE 2026-12-14T09:13Z (no commit): `origin/dev` merged in at `0a257504` with PR #377; baseline 61 cases pass (`20261214T091339Z-infra-smtp-before.jsonl`)

### Task 0.1: Current base, case set before any change

1. After PR #377 has merged: `git fetch origin dev`, then merge `origin/dev` into this branch. Confirm `internal/testutil/corpus.go` is present and `sharedCluster` exists in `postgres.go`. If #377 is still open, stop here and wait. If it closed unmerged, confirm `corpus.go` is absent from `dev`, then continue on `dev` as it is and record that in Deviations.
2. Run every top-level test of `internal/testutil` except `TestRyuk_ReapsOrphanedContainers` (list with `go test -list '.*' ./internal/testutil`), label `infra-smtp-before`; record the log path and `test-targeted cases --log <log> --status` for the PR.

No commit.

---

## Phase 1 — Mailbox and readers

**Execution Status:** ✅ SHIPPED at `8fd5bd9c` on 2026-12-14 (PR #389 merged at `ca012670`)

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

// NewMailbox returns a new mailbox: its local part is "mbx" plus 16 random hex
// digits (64 random bits), so two calls, in this or another run, share a
// mailbox only with negligible probability.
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
- The readers check the status code (Inbucket's v1 API returns 200 and `[]` for an empty mailbox, 404 for a missing message: upstream `pkg/rest/apiv1_controller.go:18-90` and its tests at the pinned commit `2d409bb`) and `t.Fatalf` with the mailbox name on any error. Their bodies are the error-returning functions `listMessages(ctx, webURL, name) ([]InboxMessage, error)`, `waitForMessages(ctx, webURL, name, n) ([]InboxMessage, error)` and `fetchMessage(ctx, webURL, name, id) (InboxMessageDetail, error)`, which take the deadline from `ctx`, so the polling and deadline paths are testable against an `httptest` server without a fake `testing.T`. Each HTTP request runs under its own `context.WithTimeout(ctx, 5*time.Second)`.
- **The headers field is `header`** (singular), per the pinned Inbucket model (`pkg/rest/model/apiv1_model.go:20-32` at `2d409bb`). `internal/notify/email_test.go:115-119` decodes `"headers"`, so its header-injection loop (`email_test.go:89-94`) iterates an empty map and checks nothing. That was reported to the orchestrator for the alert-notify session when this plan was revised; do not fix it here.
- `waitForMessages` lists, returns when `len >= n`, else waits 100 ms (`select` on `ctx.Done()` and a `time.NewTimer`, not `time.Sleep`) and lists again. When `ctx` ends it returns `fmt.Errorf("mailbox %s: want %d messages, saw %d: %w", name, n, seen, ctx.Err())`. `WaitForMessages` gives it a 10 s overall deadline covering sleeps and requests (`context.WithTimeout`), not notify's 3 s: the container is shared by every parallel test in the binary.

Tests (each `t.Parallel()`, each on `NewTestSMTP(t)` in this task, switched to `SharedSMTP(t)` in Task 2.1; mail sent with `net/smtp.SendMail` to `smtp.Host:smtp.Port`, no auth, a fixed `From`):

- `TestNewMailbox_UniqueLowerCaseLocalParts`: 200 calls give 200 distinct names; each `Address` is `Name + "@cvert-ops.test"`, each `Name` matches `^mbx[0-9a-f]{16}$`. (No container needed; `NewMailbox` on a `&TestSMTP{}`.)
- `TestMailbox_ReceivesOnlyItsOwnMail`: mailboxes A and B; send one message to A with subject S; `A.WaitForMessages(t, 1)` has one message with subject S; then `A.ListMessages(t)` holds that message (same ID and subject), and `B.ListMessages(t)` is empty. (The positive `ListMessages` check keeps an implementation that always returns nothing from passing the empty-mailbox check.)
- `TestMailbox_NamedByLocalPart`: send to `strings.ToUpper(A.Name) + "@other.test"` (the same local part upper-cased, at another domain); A receives it. This pins both properties the isolation rests on: the mailbox is named by the local part, lower-cased (upstream `pkg/config/config.go:60`, `pkg/policy/address.go:354-358` at `2d409bb`). Addresses that differ only in domain therefore share a mailbox, which is why the local part is the random part. If it fails, inspect the container's mailbox-naming configuration before changing the design; STOP and raise it.
- `TestMailbox_MessageHasHeaders`: send two messages to A, subject S1 with header `X-Cvert-Test: one`, subject S2 with `X-Cvert-Test: two`. `A.WaitForMessages(t, 2)` returns two non-empty, distinct IDs; for each, `A.Message(t, id)` has that `ID`, its own subject, and `Headers` holds its own `X-Cvert-Test` value (key matched case-insensitively, value exactly `one` or `two`). A reader that always returns the newest message, or decodes the wrong field, fails.
- `TestWaitForMessages_PollsUntilCountReached` (no container): an `httptest` server answers the list path with one message for the first two requests and two messages afterwards, counting requests with an `atomic.Int32` (the server serves requests on its own goroutines). `waitForMessages(ctx 10 s, ..., n=2)` returns two messages after at least three requests.
- `TestWaitForMessages_ReportsTimeout` (no container): an `httptest` server always answers `[]`. Take the start time, then create a 300 ms context; `waitForMessages` returns an error that `errors.Is` `context.DeadlineExceeded` and contains `want 1 messages, saw 0`, after at least 300 ms. (No request count and no upper bound: the polling test proves repetition, and a loaded `-race` runner must not fail a correct implementation.)
- `waitForMessages` gives the same diagnostic whichever way the deadline ends it: if a list request fails because `ctx` ended (`ctx.Err() != nil`), it returns the `mailbox %s: want %d messages, saw %d: %w` error with the last count seen, not the raw HTTP error.

Commit: `test(testutil): per-test SMTP mailboxes and Inbucket readers`, with its log entry.

---

## Phase 2 — One container per binary

**Execution Status:** ✅ SHIPPED at `a042f826` (break tests recorded in `e33bfdc6`) on 2026-12-14 (PR #389 merged at `ca012670`)

### Task 2.1: `SharedSMTP` and `Run`

**Files:**
- Modify: `internal/testutil/smtp.go`, `internal/testutil/postgres.go` (`Run`)
- Modify: `internal/testutil/smtp_test.go`

Design:

```go
// smtpSink is an Inbucket container and its connection details.
type smtpSink struct {
	ctr  *inbucket.InbucketContainer
	info *TestSMTP
}

// smtpShare starts one sink on first use and returns it, or its start error, to
// every caller. Tests build their own with a fake start; the binary's is sharedSMTP.
type smtpShare struct {
	start func(ctx context.Context) (*smtpSink, error)
	once  sync.Once
	sink  *smtpSink // nil until a start succeeded; Run terminates it
	err   error
}

var sharedSMTP = &smtpShare{start: func(ctx context.Context) (*smtpSink, error) { return startSMTP(ctx) }}

// errSMTPStartInterrupted is the result left behind if the start panics: the
// Once is done either way, and no caller may then see a nil sink as success.
var errSMTPStartInterrupted = errors.New("shared SMTP sink start did not finish")

// get starts the sink on the first call and returns that start's result to all.
func (s *smtpShare) get(ctx context.Context) (*smtpSink, error) {
	s.once.Do(func() {
		s.err = errSMTPStartInterrupted
		s.sink, s.err = s.start(ctx)
	})
	return s.sink, s.err
}

// sharedSMTPInfo checks that TestMain called Run, then returns the binary's sink.
func sharedSMTPInfo() (*TestSMTP, error)

// SharedSMTP returns the test binary's Inbucket SMTP sink, starting it on first
// use. Every caller gets the same server; give each test its own Mailbox. The
// container is terminated by Run, so the package's TestMain must call Run.
func SharedSMTP(t *testing.T) *TestSMTP // t.Fatalf on sharedSMTPInfo's error

// startSMTP starts an owner-labelled Inbucket container. A container that was
// created but did not become ready, or whose connection details cannot be read,
// is terminated before the error is returned.
func startSMTP(ctx context.Context, opts ...testcontainers.ContainerCustomizer) (*smtpSink, error)

// closeSharedContainers terminates the shared Postgres cluster and the shared
// SMTP sink, each if it was started. Run calls it after the tests.
func closeSharedContainers(c *cluster, s *smtpSink)
```

- `sharedSMTPInfo`: `checkRunner()` first (as `sharedCluster`), then `sharedSMTP.get(context.Background())`, returning `sink.info`. `SharedSMTP` wraps it with `t.Helper()` and `t.Fatalf`. No `t` inside the Once. A failed start is cached: every later caller fails with the same error, as the cluster does. A panicking start leaves `errSMTPStartInterrupted` (the corpus template's pattern, `internal/testutil/corpus.go`, `prepare`).
- `startSMTP` gets the owner label from `OwnerOption()` (`owner.go:52`, the no-`t` form the cluster uses), not `ownedContainer(t)`, followed by any `opts`. Cleanup on every failure path: as soon as `inbucket.Run` returns a non-nil container (it can return one together with an error, `modules/inbucket@v0.42.0/inbucket.go:50-58`), a deferred function terminates it unless a `started` flag was set just before the successful return. The termination uses a fresh `context.WithTimeout(context.Background(), 30*time.Second)`, because `Terminate` passes its context to the container removal; a termination error goes to stderr, as in `startCluster`. This covers a failed readiness wait and a failed `SmtpConnection` or `WebInterface` read alike.
- Move `NewTestSMTP`'s parsing of `SmtpConnection` and `WebInterface` into `smtpInfo(ctx, ctr) (*TestSMTP, error)`; `NewTestSMTP` calls it and keeps everything else (its signature, `ownedContainer(t)`, the `t.Cleanup` termination registered before the start error is checked).
- `Run` becomes: `runActive.Store(true); code := m.Run(); closeSharedContainers(shared, sharedSMTP.sink); return code`. `closeSharedContainers` closes `c` if non-nil and terminates `s.ctr` if `s` is non-nil, each independently, reporting a termination error on stderr. This is what makes a binary that only ever used SMTP clean up. `Run` reads `sharedSMTP.sink` after `m.Run` returns, when no test runs; that read happens after every `get` (all tests have finished), so it does not race.
- Update `Run`'s doc comment to say it terminates the shared Postgres container and the shared SMTP sink, if started, and the `CLAUDE.md`-referenced requirement that a package calling `NewTestDB` or `SharedSMTP` needs `TestMain` with `Run`.

Tests:

- Switch Task 1.1's three container tests (`ReceivesOnlyItsOwnMail`, `NamedByLocalPart`, `MessageHasHeaders`) to `SharedSMTP(t)`; the naming test and the two `httptest` tests use no container.
- `TestSmtpShare_ConcurrentFirstUseStartsOnce` (no container): a fresh `&smtpShare{start: fake}` whose fake counts calls (`atomic.Int32`) and returns one `*smtpSink`; eight goroutines (`sync.WaitGroup.Go`) call `get`, each into its own slot; the start ran once and all eight got the same pointer and nil error.
- `TestSmtpShare_CachesFailedStart` (no container): the fake returns a sentinel error; eight concurrent `get`s and a ninth all return an error that `errors.Is` the sentinel, the start ran once.
- `TestSmtpShare_InterruptedStartLeavesError` (no container): the fake panics with a sentinel value; the first `get`, called in a function that recovers, panics with it; a second `get` returns `errSMTPStartInterrupted` and a nil sink.
- `TestSharedSMTPInfo_RequiresRun` (not parallel, the shape of `TestCheckRunner_RequiresRun`): with `runActive` false, `sharedSMTPInfo` returns the `testutil.Run` error without starting anything (`sharedSMTP` is not touched: the check comes first). Restore `runActive` in a cleanup.
- `TestSharedSMTP_OneServerPerBinary`: two `SharedSMTP` calls return the same `*TestSMTP`, and a mailbox from each receives mail sent through the other's `Host:Port`. (The pointer check alone could see an already initialized global; the share tests above prove start-once.)
- `TestStartSMTP_RemovesContainerThatFailsToStart`: `startSMTP` with a `cvert-ops.test.case=<uuid>` label and a custom `wait.Strategy` whose `WaitUntilReady(ctx, target)` records the target container's ID and labels (through `target.Inspect`) and returns a sentinel error. Right after `startSMTP` returns, and before any assertion that can stop the test, register a `t.Cleanup` that force-removes the recorded container by ID if one was recorded, ignoring only a not-found error (break test 6 relies on it). Then: the returned error `errors.Is` the sentinel; a container ID was recorded (a start that failed before creating a container records none and fails the test); its labels hold the marker and both owner labels, `cvert-ops.test.owner-pid` and `cvert-ops.test.owner-start` (`owner.go:25-28`); inspecting the recorded ID fails with an error classified as not found (`errdefs.IsNotFound` or the client's equivalent; any other inspection error fails the test, unlike `containerExists` in `owner_test.go`, which treats every error as absence); and no container has the marker label.
- `TestCloseSharedContainers_TerminatesSMTPWithoutCluster`: start a private sink with `startSMTP(ctx, <marker label>)`, register an emergency `t.Cleanup` that terminates it (ignoring a not-found error), check one container has the marker label; `closeSharedContainers(nil, sink)`; then no container with the marker label remains. This is the "binary that never started Postgres" case; that `Run` calls `closeSharedContainers` is checked by reading the code, not by a test.

Commit the green implementation, with its log entry, **before** any break test: `test(testutil): one SMTP sink per test binary`.

Break tests (required; quote the failing line in the PR). Each starts from a clean tree (`git status --short` empty), changes one file, runs the named tests, and is restored with `git checkout -- <file>` followed by `git status --short` (empty again):
1. `closeSharedContainers` skips the SMTP termination: `TestCloseSharedContainers_TerminatesSMTPWithoutCluster` fails.
2. `NewMailbox` uses a fixed name: `TestNewMailbox_UniqueLowerCaseLocalParts` fails, and `TestMailbox_ReceivesOnlyItsOwnMail` fails because B holds A's message.
3. `InboxMessageDetail.Headers` tagged `json:"headers"` (notify's current tag): `TestMailbox_MessageHasHeaders` fails.
4. `waitForMessages` returns after the first list: `TestWaitForMessages_PollsUntilCountReached` fails.
5. `get`'s body replaced by `return s.start(ctx)` (no Once, and no shared writes, so the break itself is race-free): `TestSmtpShare_ConcurrentFirstUseStartsOnce` fails (more than one start).
6. `startSMTP` drops the deferred termination: `TestStartSMTP_RemovesContainerThatFailsToStart` fails (the recorded container still exists; the test's own cleanup, registered right after the start, removes it).
7. `Mailbox.ListMessages` returns `nil` without a request: `TestMailbox_ReceivesOnlyItsOwnMail` fails on A's positive check.

```
After completing this group:
Review the batch once, from a perspective the individual tasks did not
apply (here: can any path leave an Inbucket container running after Run
returns, or let two tests read each other's mail?). Run further rounds
only while the previous round produced material findings.
```

---

## Phase 3 — PR

**Execution Status:** ✅ SHIPPED 2026-12-14: PR #389 merged at `ca012670` (09:42Z), every CI job passing on `3361deaf`; PR review 2 rounds, mergeable

### Task 3.1: After-run, lint, PR

1. Run the Phase 0 list plus every new test, label `infra-smtp-after`; `test-targeted diff-cases --before <Phase 0 log> --after <this log>`: only additions.
2. `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
3. PR to `dev` titled `test(testutil): one SMTP sink per test binary with per-test mailboxes`. Body: runner STATUS lines and log paths, the case-set diff, the seven break tests with their failing lines, the header field-name finding, the Astra review rounds, the expected adopters (`internal/notify` 2 tests, with the moved readers replacing `email_test.go:108-166`; `internal/api` 3 `NewTestSMTP` callers and the 14 password-reset tests on port 1025, each moving to `SharedSMTP` and its own `Mailbox`; registration and resend send the same subject, so a resend test records the first message ID and requires a new one; forgot-password sends asynchronously, so it waits), "Full suite: not run".
4. Before waiting for CI: correct `inventory-internal-testutil.md` section 7's SMTP row, whose clause "two addresses differing only in domain never share one" is wrong (they share a mailbox; the random local part is what isolates tests), and update this plan's Execution Status, each in its own commit with the PR open. Push, so the final head carries everything.
5. Wait for CI on that final head through the app's PR monitor; every job must pass. A fix pushed after that makes a new head: wait again. Then send the orchestrator one line with the head SHA and the CI result.
