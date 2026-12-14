# Test audit: API-U3, mail tests on the shared SMTP sink with receipt assertions — plan

**Goal:** The `internal/api` tests that send mail send it to the test binary's shared Inbucket sink, each to its own mailbox, and assert that their message arrived, instead of sending to whatever listens on the host's port 1025 (14 password-reset tests) or starting their own container (the email-verification resend tests). Every test keeps its name and its existing assertions; the receipt assertions are added.

**Architecture:** Test-only, in `internal/api/auth_email_verification_test.go`, `internal/api/auth_password_reset_test.go` and `internal/api/disabled_account_test.go`. The server builders keep their signatures and take the shared sink's host and port inside (`testutil.SharedSMTP`, PR #389, `ca012670`). Each test that sends mail, or must not, uses its own `Mailbox` address (`testutil.SharedSMTP(t).NewMailbox(t)`) and reads it with `WaitForMessages`/`ListMessages`.

**Tech Stack:** Go 1.27 `testing`, `testutil.SharedSMTP` and `Mailbox`, the campaign runner `test-targeted`.

**Source:** finding in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` (password-reset tests send to host port 1025, which is the developer's Mailpit when it runs) and decision D8 in `DECISIONS.md` (the shared sink is built for correctness); assigned by the orchestrator on 2026-12-14 (09:35 UTC) after PR #389 merged. Sink design: `dev/plans/2026-12-14-shared-smtp-sink-plan.md`; adopters: PR #389's body, "Expected adopters".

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, `gpt-6.3-astra`, cross-model, turn 16): "ready to execute after correcting the resend loop and making the address substitutions and receipt-check ordering explicit; no further round needed"; applied
**Overall:** Phases 1-4 committed (`b2850cbd`, `60d39568`, `222586c6`; Phase 1 runs only); Phase 5: runs done, lint clean, PR next.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Selection and before-run | ✅ Done | — (runs only) | 27 names; `api-u3-before` PASS |
| 2 — Verification tests on the shared sink | ✅ Committed | `b2850cbd` | 3 breaks red |
| 3 — Password-reset tests on the shared sink | ✅ Committed | `60d39568` | 3 breaks red |
| 4 — Link assertions from the mail body | ✅ Committed | `222586c6` | PR #404 merged at `82cdb048`; 2 breaks red |
| 5 — Runs, lint, PR | 🚧 In progress | — | timing pair SAME, race ×3, lint 0 |

### Deviations
- Plan review: independent cross-model rounds by the session's Astra collaborator, not `plan-review-cycle` (the campaign forbids starting Claude subagents, `CAMPAIGN.md` section 11).
- PR review (turn 17): `wantMail` rejects repeated message IDs and `mailedToken` requires the link to be a whole word (`c349e0a4`, with a boundary break). The evidence counts and wording were corrected (15 deliveries, 25 warning records; 26 + 1 tests; first before-run at `d316885d`, docs only after `58efbcbc`; sink start 1.15 s).
- Round 2 (turn 16): the resend loop counts `2+i`; every request uses the user's mailbox address (the disabled forgot-password request body especially); the registration receipt is checked before forgot-password; subjects are compared as a multiset; the link phase follows the link (the orchestrator's preference) and names PR #404.
- Round 1 (turn 15) changed four things, each reported to the orchestrator on 2026-12-14:
  - The builder signatures stay as they are, because three callers in `disabled_account_test.go` use them.
  - No `To` header assertion: production mail goes to Bcc recipients only, so receipt in the test's private mailbox is the delivery evidence.
  - Breaks are specific to each receipt check.
  - The link check validates the mailed token through the store's hash lookup, because the database holds only the token's hash.

### Discoveries
- Step 5 of Phase 2: `TestResendVerification_SMTPFailure` needs no change; its dial to `localhost:19999` is refused at once and the whole test took 0.65 s (`api-u3-before`).
- The after-run is about 1.8 s slower than the adjacent base run although it starts 1 Inbucket container instead of 3. Before, 15 deliveries to port 1025 (10 verification, 5 reset) were refused at once, producing 25 warning records that no test checked; now they are delivered and waited for. The pair cannot isolate how much of the difference that accounts for.
- `testutil.InboxMessageDetail` (at `ca012670`) carries the subject and headers, not the body. The orchestrator asked the infra session to add the body (text and HTML), and Phase 4 uses it once that merges.
- Production mail has no `To` header. `internal/notify/email.go:24-41` sends to Bcc recipients only, and go-mail v0.7.3 writes `To` only when it is set. Inbucket files a message by recipient local part only, so mailbox isolation does not check the recipient domain.
- `TestResetPassword_ValidToken` does not use the token it mails. It creates its own token through the store (`auth_password_reset_test.go:171-188`), despite its comment.

## Context the executor needs

- **The sink** (`internal/testutil/smtp.go` at `origin/dev`): `testutil.SharedSMTP(t) *TestSMTP` (`Host`, `Port`, `WebURL`) returns one Inbucket container per test binary. It starts on first use (concurrent first callers wait on one `sync.Once`, so every one of their elapsed figures can include the start) and is terminated by `testutil.Run`; `internal/api/main_test.go` calls it. `s.NewMailbox(t) Mailbox` returns `Address` (`mbx<16 hex>@cvert-ops.test`, random per call) and `Name`. `m.ListMessages(t) []InboxMessage` takes one snapshot (`ID`, `Subject`; order not guaranteed). `m.WaitForMessages(t, n)` waits up to 10 s for **at least** `n`, so follow it with an exact-count check. `m.Message(t, id)` returns `ID`, `Subject` and `Headers`.
- **Subjects** (`internal/notify/templates`): verification `Verify your CVErt Ops email address`; password reset `Reset your CVErt Ops password`.
- **When mail is sent:**
  - Registration sends the verification mail synchronously when `SMTPHost` is set (`auth.go:203-208`; a delivery error does not fail registration).
  - Resend sends it synchronously with the same subject, and returns its delivery error (`auth_email_verification.go:130-139,175-188`). With `SMTPHost` empty, it creates the token and returns nil without sending (`:145-161`).
  - Forgot-password creates the token, then sends in a goroutine with `context.WithoutCancel` (`auth_password_reset.go:124-166`). Server `Close` does not cancel it, and the sink lives until the binary ends. For an unknown, OAuth-only or disabled account, or at the per-user limit, the handler returns before the goroutine (`:95-122`). With `SMTPHost` empty it still tries to send and the go-mail client rejects the empty host.
  - Login, reset-password and MFA steps send no mail (`auth.go:393-420`, `auth_password_reset.go:241-337`). Tests that create reset tokens or MFA credentials through the store send none.
- **Expected mailbox contents** (Astra turn 15, from the setup paths):

| Test | Verification | Reset | Total |
|---|---:|---:|---:|
| `TestResendVerification_Authenticated` | 2 | 0 | 2 |
| `TestResendVerification_RateLimit` | 4 | 0 | 4 |
| `TestForgotPassword_ExistingUser` | 1 | 1 | 2 |
| `TestForgotPassword_NonexistentUser` | 0 | 0 | 0 |
| `TestForgotPassword_RateLimit` | 1 | 3 | 4 |
| `TestResetPassword_ValidToken` | 1 | 1 | 2 |
| `TestResetPassword_ExpiredToken`, `_UsedToken`, `_WeakPassword`, `_ConcurrentUse` | 1 each | 0 | 1 each |
| `TestResetPassword_InvalidToken` | 0 | 0 | 0 |
| the three MFA reset tests | 1 each | 0 | 1 each |
| the three disabled-account tests | 0 each | 0 | 0 each |

- **The callers** (`git grep -n -E '(newPasswordReset(MFA)?Server|newEmailVerificationServerWithSMTP)\(' -- 'internal/api/*_test.go'`):
  - `newEmailVerificationServerWithSMTP(t, maxPerHour)` (`auth_email_verification_test.go:44-69`): `TestResendVerification_Authenticated` (`:215`), `TestResendVerification_RateLimit` (`:326`), and `TestResendVerification_RefusesDisabledAccount` (`disabled_account_test.go:254-281`).
  - `newPasswordResetServer` (`auth_password_reset_test.go:24-46`): nine tests in that file, plus `TestForgotPassword_DisabledAccountGetsNoToken` (`disabled_account_test.go:285-310`) and `TestResetPassword_RefusesDisabledAccount` (`:314-350`).
  - `newPasswordResetMFAServer` (`:406-432`): `TestResetPassword_WithMFAEnrolled_ReturnsPendingToken` and `_NoMFA_NotRequired_ReturnsEmpty`.
  - The inline config of `TestResetPassword_NoMFA_Mandated_ReturnsPendingToken` (`:520-540`).
  - That makes 14 password-reset tests (12 in `auth_password_reset_test.go`) and 3 tests on the verification SMTP builder.
  - `TestResendVerification_SMTPFailure` (`:385-460`) uses `localhost:19999` on purpose.
  - `newEmailVerificationServer` (`:23-42`) sets no SMTP host and stays.
  - The disabled-account tests create their users through the store, so no registration mail is sent.
- **Holds:** check `CAMPAIGN.md` section 3 and `gh pr list --base dev --state open --json number,title,files` for `auth_email_verification_test.go`, `auth_password_reset_test.go` and `disabled_account_test.go` before starting. If a file is held, leave it, keep the builder signatures, rerun its callers unchanged and say so in the PR.
- **Runner, Codex and PR rules:** as in `dev/plans/2026-12-14-test-audit-api-u2-u6f-u6b-plan.md`, "Context the executor needs". `codex-collab` takes Codex slots itself. Log entry names come from `date -u`. CI must pass every job before the ready line (`CAMPAIGN.md` section 10). Do not print raw links or tokens in failure messages.

## Phase 1 — Selection and before-run

**Execution Status:** ✅ DONE on 2026-12-14 (runs only; base `58efbcbc`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 and §16

- [x] **Step 1: selection**, frozen for the case-set, timing and race runs (breaks and per-phase runs select subsets). From the worktree root in PowerShell:

```powershell
$names = git grep -h -E '^func Test' HEAD -- internal/api/auth_email_verification_test.go internal/api/auth_password_reset_test.go internal/api/disabled_account_test.go internal/api/scim_roles_test.go |
    ForEach-Object {
        if ($_ -match '^func (Test(?:VerifyEmail_|ResendVerification_|ForgotPassword_|ResetPassword_)\w+|TestRoleRecompute_SingleGroup)\(') { $Matches[1] }
    } | Sort-Object -Unique
$names.Count
($names -match '^Test(Forgot|Reset)Password_').Count
$names | Set-Content -Encoding utf8 C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u3-names.txt
```

  Expected 27 names, 14 of them password-reset tests. The control `TestRoleRecompute_SingleGroup` is database-only.
- [x] **Step 2: before-run** on the branch base (label `api-u3-before`): PASS. Record the base SHA for Phase 5. Record whether anything listened on host port 1025 before and after the run (`Test-NetConnection localhost -Port 1025 -InformationLevel Quiet`), because it changes what the before-run's sends cost. Also record `TestResendVerification_SMTPFailure`'s elapsed. This run is the case-set evidence; the timing pair is taken in Phase 5.

## Phase 2 — Verification tests on the shared sink

**Execution Status:** ✅ COMMITTED at `b2850cbd` on 2026-12-14; ships with the Phase 5 PR

- [x] **Step 1:** `newEmailVerificationServerWithSMTP` keeps its signature and takes the sink inside: `smtp := testutil.SharedSMTP(t)`, then `SMTPHost: smtp.Host`, `SMTPPort: smtp.Port`. Update its doc comment.
- [x] **Step 2:** `TestResendVerification_Authenticated`:
  - Make `mbx := testutil.SharedSMTP(t).NewMailbox(t)` and register and log in with `mbx.Address`.
  - After registration: `WaitForMessages(t, 1)`, then exactly one message with the verification subject and a non-empty ID. Record the ID.
  - After the resend (200, as now): `WaitForMessages(t, 2)`, then exactly two, both with the verification subject, the registration's ID still there and one new, distinct, non-empty ID.
- [x] **Step 3:** `TestResendVerification_RateLimit`, with its own mailbox address:
  - After registration, exactly one message, with its ID recorded.
  - The loop is zero-based (`for i := range 3`, `:347`), so after accepted resend `i`, `WaitForMessages(t, 2+i)` and exactly `2+i` messages, all with the verification subject, every earlier ID kept and one new, distinct, non-empty ID each time.
  - After the 429 (as now), a snapshot still has exactly 4, with the same IDs.
  - The token-count assertion stays.
- [x] **Step 4:** `TestResendVerification_RefusesDisabledAccount` (`disabled_account_test.go:254-281`) takes its own mailbox address for its user. After its refusal (as now), a snapshot of the mailbox is empty. Its other assertions stay.
- [x] **Step 5: `TestResendVerification_SMTPFailure`.**
  - If its before-run elapsed or the log show a slow dial (name lookup, both address families, or Windows' retries of a refused connect), point it at `127.0.0.1` port 1, the loopback convention of `internal/notify/webhook_test.go:263-288`. The repository expects a prompt refusal there on its test hosts.
  - The test's elapsed also includes database setup, hashing and login (1.11 s in the baseline), so judge the dial from the log and the before/after difference, not a fixed threshold.
  - Its assertions stay. If it is already fast, leave it and say so.
- [x] **Step 6: breaks**, each undone with the Edit tool and checked with `git diff`:
  - `api-u3-break-verify-nosend`: `SMTPHost: ""` in `newEmailVerificationServerWithSMTP`. `_Authenticated` and `_RateLimit` FAIL on their first receipt wait. `_RefusesDisabledAccount` still PASSES.
  - `api-u3-break-resend-noresend`: keep sending, but in `_Authenticated` expect a third message instead of a second. It must FAIL on the resend wait after the registration check has passed. This shows the wait catches a missing delivery, not the ID comparison; the PR must not claim more.
  - `api-u3-break-smtpfail-reachable`: point `TestResendVerification_SMTPFailure` at the sink's host and port, with its own mailbox address used at registration, lookup and login (`:411,421,429`). Resend then succeeds, and the test FAILS at `auth_email_verification_test.go:453`, which rejects a 200 "Verification email sent.".
- [x] **Step 7:** Run the verification tests (label `api-u3-p2`): PASS. Commit with a log entry. Subject: "strengthen".

## Phase 3 — Password-reset tests on the shared sink

**Execution Status:** ✅ COMMITTED at `60d39568` on 2026-12-14; ships with the Phase 5 PR

- [x] **Step 1:** The three builders keep their signatures and take the sink inside: `smtp := testutil.SharedSMTP(t)`, then `SMTPHost: smtp.Host`, `SMTPPort: smtp.Port`. `SMTPFrom` and `ExternalURL` stay as they are.
- [x] **Step 2: receipt assertions**, per the expected-contents table.
  - Every user gets its own mailbox (`testutil.SharedSMTP(t).NewMailbox(t)`). Use the same address in every registration, request body, lookup and login for that user, instead of a literal email.
  - Check the registration receipt right after registration, before any forgot-password request: `WaitForMessages(t, 1)`, then exactly one message with the verification subject.
  - Then wait for the reset messages and check them separately. Compare the mailbox as an unordered multiset of subjects: for example, `TestForgotPassword_RateLimit` needs exactly one verification subject and three reset subjects.
  - `TestForgotPassword_NonexistentUser` sends to a mailbox address with no user. After its response, a snapshot is empty.
  - `TestForgotPassword_RateLimit`: wait for the registration message and all three reset messages, record their IDs, then send the fourth request. A snapshot is unchanged afterwards, and the token-count assertion stays.
  - The disabled-account tests use `createDisabledUser` (`disabled_account_test.go:26-39`) with a mailbox address. `TestForgotPassword_DisabledAccountGetsNoToken` must use that address in its request body too (`:293`); otherwise it tests the unknown-user path. A snapshot after each test is empty.
  - `TestResetPassword_InvalidToken` is unchanged.
  - The empty snapshots show nothing arrived by then. They do not prove a misplaced asynchronous send could never arrive; say so in the PR.
- [x] **Step 3: breaks**, each undone with the Edit tool and checked with `git diff`:
  - `api-u3-break-reset-noverify`: `SMTPHost: ""` in `newPasswordResetServer`. Every registering test in it FAILS on its verification receipt; `_NonexistentUser`, `_InvalidToken` and the two disabled-account tests PASS.
  - `api-u3-break-reset-subject`: change the expected reset subject to a wrong string. `TestForgotPassword_ExistingUser`, `_RateLimit` and `TestResetPassword_ValidToken` FAIL on the reset receipt after their registration receipt has passed.
  - `api-u3-break-resetmfa-noverify`: `SMTPHost: ""` in `newPasswordResetMFAServer` and in the inline config. The three MFA tests FAIL on their verification receipt.
- [x] **Step 4:** Run the password-reset and disabled-account tests (label `api-u3-p3`): PASS. Commit with a log entry. Subject: "strengthen".

## Phase 4 — Link assertions from the mail body (when the body field has merged)

**Execution Status:** ✅ COMMITTED at `222586c6` on 2026-12-14; ships with the Phase 5 PR

The orchestrator wants the link asserted from the mail, because the message is what the user gets. The infra session's PR #404 adds the message body (`InboxMessageDetail.Body.Text` and `.Body.HTML`) to what `Mailbox.Message` returns. Use its merged revision.

If PR #404 has merged when Phases 1-3 are ready, merge `origin/dev` and do this phase in the same PR, as its own commit after Phase 3. Otherwise:
- mark this phase ⏸ DEFERRED pending PR #404 (https://github.com/scarson/CVErt-Ops/pull/404, adds the body to `Mailbox.Message`);
- open the PR without it, and say so in the body;
- add it as a small follow-up PR.

The database stores only a hash of each token (`internal/store/queries/password_reset.sql:4-11`, `email_verification.sql:4-11`), so a link cannot be rebuilt from the database.

- [x] **Step 1:** In `TestForgotPassword_ExistingUser` (reset mail) and `TestResendVerification_Authenticated` (the newly delivered resend message, not the registration one; keep the test's database and registration result, now discarded at `:217,220`):
  - Read the decoded **text** body. The text templates contain the URL once; the HTML templates contain it twice.
  - Find the link. Require exactly `ExternalURL` plus the route the handler renders (read it from `auth_password_reset.go:124-145` and `auth_email_verification.go:145-165`), with one non-empty token parameter.
  - **Follow it** (the orchestrator's preference, because that is what the user does): send the token to the matching endpoint, and assert the reset or verification completes for that user. For a reset, the user can then log in with the new password. For verification, the user's `email_verified` is then true.
  - Use the store's hash lookup (`internal/store/password_reset.go:64-79`, `internal/store/email_verification.go:37-51`) instead only where following the link would change what the test is about; record which was used and why.
  - Never print the link or token.
- [x] **Step 2: breaks** (labels `api-u3-break-link-reset`, `api-u3-break-link-verify`): change the token taken from the mail by one character before the check. Each test FAILS on the link check. Undo with the Edit tool.
- [x] **Step 3:** Run, commit with a log entry.

## Phase 5 — Runs, lint, PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T10:22Z (branch `claude/test-audit-api-u3-shared-smtp`); timing pair, race and lint done

- [x] **Step 1: timing pair**, taken minutes apart with the frozen names.
  - Run the final tree (label `api-u3-after`). Then run a fresh before on the branch base in a detached short-path worktree (`git worktree add --detach C:/w/u3-base <base sha>`), copying `web/dist` from this worktree by absolute path and running the runner with `--cwd C:/w/u3-base` (label `api-u3-before-2`). Remove that worktree afterwards.
  - `diff-cases` between `api-u3-before` and `api-u3-after`, and between `api-u3-before-2` and `api-u3-after`: the case set is SAME in both.
  - Report package elapsed and the control's elapsed for both, and whether host port 1025 was listening around the `api-u3-before-2` run, checked again at that time.
  - Run the runner as the campaign README gives it (`dev/test-suite-audits/2026-12-14/README.md`, the Python invocation), since the extensionless runner does not resolve as a bare command in PowerShell.
  - Report the sink's start cost from the container log lines. The first callers' elapsed include it.
- [x] **Step 2:** `--count 3 --race` on the frozen names (label `api-u3-race3`): three passes each, no `DATA RACE`.
- [x] **Step 3:** `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- [ ] **Step 4:** Commit the plan banners with their own log entry, push, and open a PR to `dev` titled `test(api): mail tests on the shared SMTP sink, each asserting its message arrived`. The body covers:
  - what each test now asserts, per the expected-contents table;
  - the Bcc point, the local-part limit, and the snapshot limit;
  - that the password-reset tests no longer depend on host port 1025;
  - the breaks with their failure lines;
  - the case set, the timing pair with its control, and the race run;
  - runner status lines and log paths;
  - whether Phase 4 ran or is deferred;
  - the Astra review.

  Then wait for CI with `gh pr checks <n> --watch` in the background, and send the orchestrator the ready line with the head SHA and the CI result.

Do NOT: weaken or remove an existing assertion; change `internal/testutil`; change production code; touch held files.
