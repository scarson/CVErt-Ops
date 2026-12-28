# How the test-suite audit of 2026-12-14 was run, and how to run the next one

This document records the method used to audit CVErt Ops's default test suites with one orchestrating agent session, five child sessions and a second-model collaborator for each. It says what was done, what worked, what did not, and what to do differently, so that the next audit starts from a procedure instead of from memory.

The audit's own results are elsewhere: `dev/test-suite-audits/2026-12-14/` holds the rules (`CAMPAIGN.md`), the measurements (`baseline-timings.md`), the per-package inventories, the ranked findings (`FINDINGS.md`) and the decision log (`DECISIONS.md`).

**Status.** Written at 07:40 UTC on 2026-12-14 and revised the same hour after a critical read by the orchestrator's collaborator (`codex-collab` session `cvert-testaudit-orch`, turn 3). At that point the audit half was complete (baseline, five inventories, consolidated findings, first fix units assigned) and two fix PRs had merged. Sections 1 to 7 cover the audit half. Section 8 (the fix half) is added when the campaign ends.

**How to read the evidence.** Section 3 says what happened, including where it differed from what was intended. Where a statement rests on the orchestrator's recollection and not on a saved record, it says "recollection". Three words are used for findings about tests, and they are not interchangeable: *suspected by inspection* (one reader, reading code), *confirmed by inspection* (a second reader agrees), *demonstrated* (the production code was broken and the test stayed green, or was fixed and went red).

## 1. What was asked, in one paragraph

Audit every test that runs by default (`go test ./...`, about 3,700 top-level Go tests in 40 packages, and 696 Vitest tests), rank what the audit finds by cost (wall-clock seconds, tests that cannot fail, duplicated lines), plan fixes as file-disjoint PR-sized units, and land the fixes on `dev` with before-and-after measurements, without weakening the suite. Constraints that shaped the method: Docker is shared with other sessions on one host; at most two database-backed test runs at once; at most eight agents at once, counting Claude sessions and Codex turns in flight; test runs must be the smallest that covers the change; every PR gets a review by a second model before it opens; the user is not available for questions.

## 2. Roles

| Role | Who | Does | Does not |
|---|---|---|---|
| Orchestrator | one Claude session (Fable 5.2, high effort) | scopes; writes the rules; takes the one shared baseline; reads every inventory; consolidates and ranks; decides, with its collaborator; assigns fix units; merges PRs; talks to other sessions on the host | audit packages itself; write fixes |
| Area owner | five Claude sessions, one per file-disjoint area (four on Opus 5.5 high, the Vitest one on Sonnet 5.5 high) | inventory and findings for its area, then plans and fix PRs for the same area | touch another area's files; start other agents |
| Collaborator | one persistent `codex-collab` session per Claude session (`gpt-6.3-astra`, high effort) | independent read of the code, review of inventories, plans and PRs, second opinion on decisions | edit files; run tests |
| Toolsmith | a subagent of the orchestrator, when a tool is needed | builds and changes the shared command-line tools | campaign work |

One owner per area through both halves was the right call. The session that wrote an inventory already knows the code when it writes the fixes, and the desktop app can only start a session in a turn the user's own message began, so sessions for a later phase could not have been started later anyway.

## 3. What was done, in order

Times are UTC on 2026-12-14. The session started at 06:28.

### 3.1 Scoping (06:28 to about 06:40)

1. Read the project's testing rules and history. The history reading was delegated to a subagent, whose summary came back into the conversation and was not saved to a file; it was lost from working context when the orchestrator's context was compacted (first handoff, `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff.md`).
2. Counted, with each command written next to its result: packages, top-level tests (`go test -list '.*' ./...`, which builds and starts every test binary and lists top-level tests without running a test body; package initialisation and `TestMain` do run, and one binary printed an error line from an imported package's `init`), `func Test` declarations per package, call sites of the expensive helpers (`NewTestDB`, `SeedCorpus`), `t.Parallel`, `t.Setenv`, `time.Sleep`, `httptest.NewServer`, duplicated helper names.
3. Listed the other sessions on the host and the open PRs to `dev`, and messaged three sessions with two proposed rules: nobody restarts Docker Desktop without telling the others, and everyone announces a full-suite or timing-sensitive run. Their replies arrived at about 06:47, after the baseline had started at 06:41:48.
4. Put the scoping to the collaborator once (area split, depth of the Vitest audit, what to measure). Its reply already ranked repeated corpus seeding first.

### 3.2 Rules and sessions (06:36 to 06:45)

Three files were written: `CAMPAIGN.md` (scope, the area table, test-run discipline, what a fix PR must show, phases, PR criteria), `README.md` (index, tools, whole-suite counts with commands, the inventory template of eight sections) and `DECISIONS.md` (items for the user at the top, then numbered decisions with alternatives and reasons).

**The order differed from the intent.** The five child sessions were started at about 06:40, in the user's turn, before the rules were on `dev`; the rules PR merged at 06:45:32. The child briefs pointed at the orchestrator's working copy of the rules. Collaborator sessions made their first turns between 06:32 and 06:55, four of them in the same minutes (section 5, item 5).

### 3.3 Baseline (06:41:48 to 06:57:53)

One process per package, one package at a time, no `-race`, logs saved outside the repository:

```
go test -list '.*' ./... > baseline/go-test-list.txt          # the "ok" lines are the packages with tests
go test -json -count=1 -timeout=900s <package> > baseline/<slug>.jsonl 2>&1    # once per package, in sequence
npx vitest run --reporter=default --reporter=json             # from web/, JSON report saved as baseline/vitest.json
```

40 packages in 965 s, all passing; Vitest 696 tests in 17.95 s. Completeness was checked by counting 40 rows with exit code 0 in the loop's own record.

Derived from the logs without running a test:

- per test and per package, timeline and gaps: `test-timing-report --kind go --out timing-report baseline/*.jsonl`;
- top-level tests, cases and which top-level tests are parallel: `test-targeted timings --log <each log> --top 4000`;
- **serial test time per package** is not a column of either tool. It was computed by summing the elapsed time of the rows that `test-targeted timings` marks `parallel: no`. A top-level test is serial when its `-json` stream has no `pause` event;
- **the length of a package's serial phase** is the time from the first test start to the first `cont` event of a top-level test (the `internal/api` owner's method, `inventory-internal-api.md` section 2).

**No package was run a second time to measure it.** The Vitest owner did run more than the baseline, inside its brief: a second full suite run (56 s under load), six files under two environments, one import-time breakdown, and three runs with production code deliberately broken, restored afterwards (`inventory-web-vitest.md` sections 2 and 5).

### 3.4 The runner tool (about 06:31 to 06:58)

`test-targeted` was built by the toolsmith while scoping and the baseline went on, and arrived as the baseline ended (about 28 minutes; recollection for the start time). What it guarantees differs by language:

- **Go.** Each requested name becomes an anchored element of one `-run` expression in one `go test -json` process. A top-level name runs with all its subtests. A requested name with no `run` event gives `STATUS: NOT_FOUND`.
- **Vitest.** Selection is a file filter plus a title pattern passed to `-t`. With several titles in one call, a misspelt title can go unnoticed when another matches. Compare the cases that ran against an explicit expected list when selecting more than one title.
- **Both.** `ENV_FAIL` depends on recognising the error text of a Docker or build problem. `diff-cases` compares two logs' case sets by name and terminal status; it says nothing about the strength of an assertion.

### 3.5 Inventories, merges and assignments (07:04 to 07:31)

Each child wrote inventory files for its area, had its collaborator read the code independently and then review the draft, and opened a docs PR. Five submissions produced 19 inventory files; they follow the eight-section template with variations (extra sections, split files for large packages). Merge times: Vitest 07:04, alert and notify 07:11, `internal/api` 07:15, test infrastructure 07:28, store and feeds 07:31. The audit half took 63 minutes from session start.

For each inventory the orchestrator read the file itself, merged the PR, and sent the child its first fix units, limited to those that need no new shared helper and no file another session holds, in a stated order, one PR at a time. Helper requests went to the owner of `internal/testutil`. File claims from other sessions kept arriving after assignment, and one inventory needed a follow-up docs PR to mark the units they affect.

### 3.6 Consolidation and decisions (07:13 to 07:33)

`FINDINGS.md` was started when two inventories were in and extended as the others merged: one ranking by wall-clock across packages, then tests that cannot fail, duplicated code, inconsistencies, shared-helper requests, what other sessions' work holds back, and product behaviour found on the way. Most rows name their inventory finding, fix unit, owner and state; the shared-helper rows name demand only.

Decisions went into `DECISIONS.md`, most when made, a few retrospectively within the hour. Items the brief reserves for the user went to the top with options and, in most cases, a recommendation. The user answered two batches in one line each ("Delete both unused components; add the route-parameter tests." and "If your codex collaborator agrees, I approve those two."), then went offline with the instruction to decide with the collaborators and record for later review. From then on entries are marked as decided by the orchestrator, and the one disagreement between the orchestrator and its collaborator is left open at the top.

Twelve documentation PRs merged between 06:45:32 and 07:33:00 (#325, #327, #328, #330, #334, #336 to #342), six of them the orchestrator's own.

## 4. What worked

1. **Rules in files.** No child asked what a fix PR must show or which tests it may run.
2. **A fixed inventory template with "every count has its command next to it".** The inventories could be read side by side and consolidated in minutes each, and their numbers can be re-derived.
3. **One shared Go baseline.** Sixteen minutes of test time supplied the Go timings in every inventory.
4. **Reading parallelism off the log.** Classifying top-level tests as serial or parallel (464 serial, 624 s of the 817 s of package elapsed time) turned "the suite is slow" into a ranked list. The brief had singled out `internal/api` as the largest test binary; the largest cost was `internal/alert` (357 s against 141 s).
5. **A second model that reads the code independently before it reviews the draft.** What the collaborators contributed, by area:

   | Area | What the collaborator found | Evidence class |
   |---|---|---|
   | `internal/api` | 17 tests whose assertion a broken implementation would pass. The owner confirmed 3; 14 await confirmation in the fix units. It also rejected a stale lead from an old coverage report | suspected by inspection; 3 confirmed |
   | Alert and notify | Which behaviour each cheaper fixture would lose; that an exact-set test needs the corpus's near misses; a proposed break test that could not fail | inspection, then demonstrated in the PR |
   | Test infrastructure | That `t.Fatalf` inside a `sync.Once` leaves a half-built template with no error; which corpus consumers compare timestamps with the current time | inspection of Go's source and the callers |
   | Store and feeds | Database-isolation and connection-pool constraints on a shared corpus database | inspection |
   | Vitest | That a proposed optimisation was disabled by a missing setting; a case comparison made over two different run scopes | inspection |
   | Orchestrator | The tagged-build dependency on a constant a fix would turn into a field; that a small cap in an activation test loses matches silently; a double-counted 39 s; that removing an environment variable is not itself a measured saving | inspection |

   Negative findings were as useful as positive ones: a suspected duplicate that was intentional, an optimisation that changed coverage, a bottleneck that was unmeasured.
6. **Asking the reviewer to disprove the improvement.** The briefs that produced the most were those that named what must stay true, asked how the proposed change could violate it, and asked for an experiment that would tell.
7. **Sole ownership of the shared helper package, with the root-cause question.** Four areas reported slow serial corpus-seeding tests. The owner of the helper established why they are serial (an environment variable set for a key the fixture never uses) and compared designs. The store owner had noticed the same limiter behaviour; the infrastructure owner made it the shared explanation.
8. **Assigning per area as each inventory merged.** The first area had its units about 26 minutes before the last inventory arrived.
9. **Asking other sessions for their file lists, by name.** Two other efforts were changing test files in the same packages. Their lists went into the rules and to the affected child, and they sent one line per merge.
10. **A decision log the user can rule on in one line.**
11. **Break tables in fix PRs.** The first two fix PRs each show, per break of production code, the failing line it produced. The second also reverted one conversion because the reviewer found records the cheaper fixture did not reject.

What these did not establish: no saving in `FINDINGS.md` is measured until its fix PR measures it. The 369 s attributed to corpus seeding is the summed duration of 19 seeding tests in five packages, including their own setup, assertions and sometimes container start. Removing the environment variable permits those tests to run in parallel; it saves no measured number of seconds by itself.

## 5. What did not work

Each item says what happened, what it cost, and the fix.

1. **The orchestrator's context filled early.** The user reported 360,000 of 1,000,000 tokens used about 25 minutes in (recollection), mostly tool output, and the session was compacted. A history summary returned by a subagent was among what was lost. *Fix:* save every delegated result to a file at once; keep raw tool output out of the main session; write state to files from the first minute.
2. **The runner arrived after the work it governs had started.** Early runs used plain commands and the baseline loop was written by hand. *Fix:* the tools exist before the campaign starts. They do now.
3. **The hand-written baseline loop used a program that is not installed** (`bc`), so its duration column was empty and durations were derived from start times. *Fix:* take durations from the runner or from shell arithmetic on `date +%s`, and try the loop on one package first.
4. **A log was redirected into a directory that did not exist.** `tee` printed an error, the pipeline carried on, and the Vitest text log was lost. *Fix:* create the state directories first.
5. **The limit on concurrent Codex turns was a convention, and it was exceeded.** Session records show more than two campaign Codex turns running together in four intervals:

   | UTC | Turns at once | Circumstance |
   |---|---:|---|
   | 06:42 to 06:49 | 4 | four children started their first turn in the same minutes |
   | 07:17 to 07:22 | 4 | the orchestrator's four-turn rule was in force (next paragraph) |
   | 07:22 | 3 | the same |
   | 07:36 to 07:41 | 4 | after the two-turn rule was restored: turns launched by sessions that had not yet received the rule, and a reservation scheme that only works if every launcher uses it |

   Separately, the orchestrator made one policy error: seeing three children queue for a review, it raised the limit to four on its own reading of the user's cap (a session that only waits is not in flight). Its collaborator read the cap literally (six sessions plus four turns is ten) and held that only the user can choose the other reading. The stricter reading was restored within ten minutes and the question left for the user. Whether the cap of eight agents was itself exceeded in each interval cannot be reconstructed, because the records do not show which Claude sessions were working. *Fix:* enforce the limit in the command that starts a turn, for first turns, follow-ups and retries alike, holding the reservation until the turn ends. This was commissioned from the toolsmith as a group limit in `codex-collab`. Ask the user before the campaign how a waiting session counts.
6. **Review capacity, not test capacity, was the bottleneck.** With six Claude sessions and two review slots, plans queued within minutes. *Fix:* choose the number of areas from the review capacity left after counting the orchestrator: four areas and an orchestrator leave three slots under a cap of eight. Batch two or three small related units into one plan. Keep the plan review and the PR review distinct, so that a bad plan is caught before it is implemented; reuse a plan review for the PR only where it covered the exact change.
7. **A rule change was sent to three of five sessions.** *Fix:* one edit to the rules file and the same message to every session, in one step.
8. **Messages to a busy session queue, and each starts a turn of its own.** One session accumulated six (recollection). Superseded instructions can then be acted on in order. *Fix:* one self-contained message at a time where possible; each says which earlier message it replaces.
9. **A whole-run average hid a package's structure.** `internal/api` averaged 6.05 tests in flight and the orchestrator called it "already well parallelised"; it is a 101 s serial phase followed by a 36 s parallel phase. *Fix:* report the two phases, never the mean.
10. **"No test running" was read as idle time.** The timing tool does not count a parent test as running while it sets up before its first subtest. Most of 117 s of "idle" in `internal/alert` was setup inside serial parents; the area owner had it right and the consolidated text had it wrong until the collaborator's review. *Fix:* check what a derived number excludes before writing a sentence about it.
11. **Two sorted lists were pasted side by side with different orderings**, putting one package's numbers on another's row. Caught before it was written down. *Fix:* join on a key, with `LC_ALL=C`.
12. **Times written from memory drifted** by up to ten minutes (recollection). *Fix:* take every time from `date -u`.
13. **Each area numbered its helper requests independently.** *Fix:* name a helper by what it does.
14. **Three reviewers examined the same design.** The orchestrator's, the infrastructure owner's and the store owner's collaborators each worked on the corpus template. *Fix:* the helper's owner holds the design; the consuming areas are asked only for counterexamples that would break it.
15. **Two questions reached a reviewer after the fact.** The concurrency rule was already in force when the collaborator saw it, and one case comparison had been made over unequal scopes before its reviewer saw it. *Fix:* put the procedure itself (limits, how case sets are compared) to the collaborator in the first turn.
16. **Other sessions' claims on files were discovered piecemeal**, and several of the largest savings turned out to be held. *Fix:* ask every active session for its file list during scoping.
17. **Twelve docs PRs in 48 minutes, each commit with its implementation-log entry.** *Fix:* agree with the user that a campaign's own documents are committed at milestones.
18. **Children started before the rules were on `dev`.** Harmless here because the briefs pointed at the working copy, but one inventory cited a file its branch did not have. *Fix:* section 6, steps 2 and 3.

## 6. Procedure for the next audit

### Step 1. Establish authority

Record in the decision log, before anything else, the user's answers to: how the agent cap counts a session that is only waiting on its own review; whether the campaign may add coverage it finds missing; whether it may change production code only to create a test seam; who may approve a deletion; what review each PR needs; what test gate applies to a merge, where it differs from the repository's ordinary rule; and who decides when the user is offline. Record how sessions can be started (in this app, only in a turn the user's message began).

### Step 2. Prepare the workspace

- Record the starting commit.
- Check the tools and try each once: `test-targeted`, `test-timing-report`, `go-test-inventory`, `codex-collab` (toolsmith catalog). Set the Codex group limit with `codex-collab group set` once that command exists.
- Create the state directory with `baseline/`, `runs/` and `codex/`.
- Prepare the worktree: `web/dist` built or copied, `npm ci` in `web/`.
- Copy `CAMPAIGN.md`, the `README.md` template and the `DECISIONS.md` layout from `dev/test-suite-audits/2026-12-14/`, edit them, and merge them to `main`. This is the rules revision every owner reads.
- List running sessions and open PRs. Get each active session's file list. Agree the Docker-restart and big-run announcements and wait for the replies.

### Step 3. Start the owners

- Choose areas by files, so PRs can land in any order; by review demand, so the review slots are not the bottleneck; and by shared dependencies, so that one owner holds each shared helper package and gets the root-cause question for every cost that passes through it.
- A cheaper model served well for one bounded, well-specified area with a clear oracle (the Vitest inventory). That is one example, not a general rule.
- If sessions must be created before the rules are merged, create them waiting, and release work only when each has confirmed the rules revision it read.
- Each owner's first brief to its collaborator contains: the worktree, audited commit, rules revision, assigned files and exclusions; what the owner will investigate and the separate question for the reviewer; the measurements that exist, their paths, and which are pending; the proposed decisions, the evidence against them and what must be decided now; what the reviewer must not do and how far it may verify independently; and the output wanted (file and line, evidence class, counterexample, recommended action, open questions). Six briefs from this campaign are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\` on the host they ran on; that directory is outside the repository.

### Step 4. Measure

- Start static inventory and the collaborators' independent reading while the baseline runs. Label explanations given before the numbers as hypotheses, and rank nothing by time until the numbers exist.
- One run per package, one at a time (the runner takes one Go package per call: `test-targeted go --cwd <repo> --pkg <package> --whole-package --label baseline-<slug>`), logs kept, what else was running recorded. A package that fails at container set-up is rerun alone and both runs reported.
- Check completeness: one log per package in the list, each ending in a package `pass` event.
- Derive per package: wall-clock, package elapsed, the serial tests and their summed time (no `pause` event), the serial phase (first test start to the first top-level `cont` event), the parallel phase, parent tests' own time before their first subtest, and process overhead (wall-clock minus package elapsed) separately. Do not add a parent's time to its children's.
- Rank by the expected reduction in package wall-clock. Serial time counts one for one; a parallel test counts only if it decides when the package finishes.

### Step 5. Inventory, review, consolidate

- Inventories keep the common sections and may add their own. Add two fields the 2026-12-14 template lacked: the serial and parallel phases, and the files another session's open work holds.
- Every "cannot fail" finding states its evidence class. A demonstration made by breaking several things at once says so.
- The collaborator reads the code independently first and reviews the draft second. A second review is for a draft that adds claims, evidence or decisions the first did not see.
- Record rejected leads with the reason.
- Start the findings file with the second inventory. Rank a shared cause above its symptoms. Each row has a finding, a unit, an owner, a state and, where a prerequisite exists, the commit or PR that supplies it.
- Assign independent work when its inventory merges. The owner checks file ownership again immediately before starting each unit.

A worked example from this campaign, to follow end to end: the baseline showed `internal/alert` at 357 s with 92 serial tests; its owner's inventory attributed 190 s to nine corpus-seeding tests and split one seed by feed from log timestamps; the infrastructure owner showed the tests are serial because of one `t.Setenv` and that the key it sets changes nothing; the orchestrator's collaborator set the constraints for a seeded template and rejected changing the adapters' rate limiters; the first unit (remove the `t.Setenv`, pin the corpus's completeness) was assigned with its break tests named. The files are `baseline-timings.md`, `inventory-internal-alert.md` section 2, `inventory-seedcorpus.md`, and the entry "Production changes: Astra's answer and what was decided" in `DECISIONS.md`.

### Step 6. Decide and record

- Each entry has a status, who decided, the evidence, and the decision it replaces if any.
- The user's items go at the top with options and a recommendation; the ruling is quoted under the item.
- When the orchestrator and its collaborator disagree about a limit the user set, the stricter reading is in force until the user rules.
- A reviewer's conditions become acceptance criteria that can each be checked, with a reference to the review.

### Step 7. Keep the suite as strong as it was

- Compare like with like: the same selection of tests before and after, by name and terminal status, from complete logs. A renamed or folded case needs an explicit mapping. A loop over rows without subtests needs its rows stated, and a break test.
- A passing case comparison does not show that an assertion is as strong. Strengthening or converting a test requires a break of the code it names, and a converted fixture keeps a negative control.
- Only the infrastructure owner changes `internal/testutil`; others request changes. Owners may run targeted experiments with saved evidence; the orchestrator owns the shared baseline.
- Never delete or skip a golden test or hand-edit a captured fixture. A change to a golden test's setup needs review and must keep, on purpose, whatever the old setup covered by accident. A test that asserts only its own fake goes to the user.

### Step 8. Be able to stop and resume

Keep a handoff current with: assignments per session, reviews outstanding, held files and what releases each, baseline completeness, and next actions. The two handoffs of this campaign are `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff.md` and `-handoff-2.md`; the second has the recovery prompt for the fix half.

## 7. Open at the time of writing

- The group limit in `codex-collab` was being built when sections 1 to 7 were written; it has been in use since 08:02 UTC (section 8, notes). Before that the two-turn limit rested on a reservation convention that was seen to fail.
- The stale-reservation rule of that convention lets one session remove a reservation another has just taken. It is replaced by the tool change and should not be copied.

## 8. The fix half

Written at the end of the campaign, on 2026-12-25. The notes below it were written as things happened and are kept as the record; this summary says what they add up to and what was not measured.

### What the fix half produced

- **85 fix pull requests merged to `dev`**: 76 on 2026-12-14, one on 2026-12-22 and eight on 2026-12-25. Each has its row in `dev/test-suite-audits/2026-12-14/FINDINGS.md`.
- **The full Go suite passes on the Windows host**: `go test ./... -p 2` on `dev` `8cc57416`, 10,947 of 10,958 cases pass and 11 skip, in 3 min 32 s (`dev/test-suite-audits/2026-12-14/final-run.md`).
- **Against the baseline of 2026-12-14** (`baseline-timings.md` in the same directory, packages run one at a time): the package times summed to 817 s for 6,989 cases then and to 342 s for 10,958 cases in the final run. `internal/alert` went from 349.5 s to 25.5 s, `internal/api` from 138.7 s to 68.2 s with about 850 more cases, `internal/store` from 76.3 s to 31.5 s with about 440 more cases. The two runs are not like for like: the final run had two packages running at a time, which makes each package slower, not faster, and the suite itself grew by about 4,000 cases from other sessions' work. The figures are single readings on a shared host.
- **Product defects found by fixing tests**, each recorded in `DECISIONS.md`: account lockout that never engaged for a stored email with capital letters; a 500 response that carried the database's error text; a `RoundTripper` that changed its caller's request; and API timestamps in the server's local time zone. The last was found only by the final run, because the host's zone is not UTC.

### What was not measured

- The saving of each fix against the estimate in `FINDINGS.md`, finding by finding. The pairs of runs are in the pull requests; nobody added them up.
- How many review rounds each pull request needed. Each had at least one Astra review before it opened; the rounds are in the pull request bodies and the plans.
- The Vitest suite after the baseline. The web area finished on 2026-12-14 and the web app has changed a great deal since.
- The cost of `cmd/cvert`, a package that did not exist at the baseline and took 28 to 32 s in the final runs.

### How the merge queue and the checks went

- **The orchestrator read every diff and its evidence before merging**, and said in the record what it had not re-run. That found a duplicated helper and a break test that needed the network before they merged. No campaign pull request was reverted.
- **Per-wave package checks on `dev` found what pull-request CI could not**: a test that failed only when the Docker VM's clock ran fast, and at the end three groups of tests that failed only on Windows. CI runs on Linux, in UTC, with one clock.
- **The final run failed the first time**, 20 cases in four packages, all in work other sessions had merged three days earlier. Three fix pull requests later, 37 minutes after the first run ended, it passed. A campaign that ends with "CI is green" has not run the suite where the developers run it.

### What to change next time, beyond the procedure of section 6

1. **Run the whole suite on the developers' host at the start, in a time zone that is not UTC, with CRLF checkouts**, and treat what fails there as findings. Three classes of host dependence were found at the very end that a first-day run would have shown.
2. **Know who else is writing tests.** Twice a pull request from a session outside the campaign carried work the campaign had planned (PR #409 held 28 test files; PR #574 carried a whole area's remaining units). The open-pull-request list, read by content and not only by file, is the only reliable signal, and it is read immediately before every push, with the result read before the push.
3. **Decide at the start what the campaign does when the host sleeps or a usage limit stops it.** This campaign lost a week between its 76th and 77th pull request, and found on resuming that others had done part of its remaining work.
4. **A finished area is stated by its session, against `dev` as it is, with what waits on the user in one list.** The `store-data` session's last report did this (`dev/implementation-log/2026-12-25T0935Z-store-merge-last-findings.md`), and its compiler check found 33 store methods that only tests call, which its own earlier search by name had put at five.

### Notes collected while the fix half ran

These are observations written down as they happened, so that they survive a loss of the orchestrator's context.

- **A message to a working session does not interrupt it.** A message sent to a session that is in the middle of a turn is queued and read when that turn ends. The alert session reported "next is the worker unit" at about 07:55 UTC and then worked on it for one turn of more than fifteen minutes; two messages telling it that the candidate-cap change had a deadline and came first sat unread for that time. A change of priority has to reach a session before its turn starts, or the orchestrator has to be willing to stop the turn. Stopping a turn while the session runs break tests risks leaving a mutated production file in its worktree, so it was not done here. For the next audit: each session's brief ends every report with "wait for the orchestrator's answer before starting the next unit" when an ordering question is open, and a deadline is stated in the brief of the unit it applies to.
- **A limit that agents apply by hand was exceeded twice; a limit the tool applies was not.** See section 5 and `CAMPAIGN.md` section 5. The tool change took one subagent about fifteen minutes and was switched on at 08:02 UTC with a limit of one while a turn started before the switch was still running, then raised to two.
- **Counting assertions per file is a cheap check on a consolidation change.** For PR #358 (39 spec files moved onto shared helpers) the orchestrator compared the number of `expect(` calls per file on `dev` and on the PR head with two `git grep -c` commands. No file lost any. It does not show that an assertion was not replaced by a weaker one; the reviewer's reading and the break tests cover that. The Codex reviewer had found one dropped assertion in the same PR, which the count would also have found before the fix.
- **A break test of a network guard must not need the network.** PR #353's test for "the fixture transport refuses a host that is not loopback" named a real host. With the guard removed the test sent a real request, and on a host without network access it could not fail, because the dial error also names the host. The orchestrator's review found it; the Codex review round had not run yet.
- **New tests in new files can still depend on work in flight.** PR #356 added a store test in a new file that calls a helper defined in a test file another session holds, and that expects one delivery row per rule and channel, which that session's feature changes. No held file was edited, so the file-disjoint rule passed it. The orchestrator told the other session at merge time. For the next audit the merge check asks "which helpers and which behaviour does a new test depend on, and does other work in flight change them", not only "which files does the PR touch".
- **One whole-package run on a shared host is not a measurement.** In the first per-wave check, `cmd/cvert-ops` ran 2.2 times faster than its baseline with no change to its tests, and `internal/merge` ran 41 % slower with no change at all (`dev/test-suite-audits/2026-12-14/wave-1-timings.md`). Every test in the faster package was faster by about the same factor, which is what load from other sessions looks like. The evidence for a saving is the pair of runs in the PR, taken minutes apart on the named tests. For the next audit: take the baseline twice, or at a time when nothing else runs, and record the load (which other sessions were running tests) beside every package time.
- **A fast test does not make a package fast if something else sets the package's time.** PR #359 took seven worker tests from 10 s to 0.4 s; the package's time did not move, because a Postgres container start of about 9 s had overlapped those tests all along. The audit had ranked the finding at 1.2 s for that reason, and the ranking was right. Rank by the package's serial phase and long pole, not by the sum of the tests touched.
- **A pilot on a shared host could not measure the effect it was run to measure.** PR #366 converted 48 `internal/api` tests from registering and logging in over HTTP to a caller helper, to decide whether about 600 more tests should follow. Ten alternating runs gave no usable difference at the default parallelism: two base runs of the same code differed by 50 %, and every run of the converted state overlapped another session's database run. One pair at four slots showed 0.07 s per test. The decision not to convert the rest was then made on cost and risk, with the saving recorded as not established; the reviewer corrected the orchestrator's first draft, which had treated the one pair as an upper bound. For the next audit: a pilot whose result is a time needs a quiet host or a CI job that prints per-test times (`go test -json` or `-v` in the workflow), decided before the pilot starts. A control test that does only the shared setup, run in the same invocation, separates the change from the host's load; PR #372 used one and got a clean result from two runs.
- **"It cannot pass falsely" was accepted where "it cannot fail falsely" was the question that mattered.** PR #372 pointed three tests at a helper that returns a port it has just closed. The reviewer and the orchestrator both noted that another process could take the port and both accepted it, because a connection that succeeds fails the new assertion. Three minutes after the merge, CI showed the same helper losing that race in an older test (PR #373's run, a package #373 does not touch). Under a CI gate a false failure blocks every session's merges, so it is not the cheap side of the trade. For the next audit the review brief asks both questions of every new test dependency, and a helper with a known race is fixed before more tests are pointed at it.
- **A red CI job in a package the PR does not touch is investigated before it is rerun.** For PR #373 the failing line was read first, the cause was established (the helper above), the fix was assigned and recorded in `FINDINGS.md`, and only then was the failed job rerun. A rerun without that would have hidden a flake that the campaign had just made more likely to recur (four callers of the helper instead of one).
- **A consolidation of many tests was checked row by row by an agent that had not seen the PR's own account.** PR #390 turned 80 test functions into table rows. The case comparison proves that every name survived, and a break test proves that a row can fail, but neither shows that each row still asserts what its function asserted. The orchestrator gave a fresh subagent the before and after files and one question (for every old function: equal, stronger, weaker or missing, with the line), and told it not to summarise the change. It took about eight minutes and returned 88 verdicts and three latent weaknesses in the table runners that neither the author nor the PR's reviewer had listed. For the next audit this is the standard check for any PR that folds or moves more than a handful of tests, in addition to the rename map.
- **Three more tests that cannot fail were found while fixing, not while auditing:** an error-detail check whose expected text was a substring of the log message around it (PR #388), a header check that iterated a map decoded from the wrong JSON field (PR #393), and a test that passes on an empty database (`internal/api`, fix authorized). Each was found by someone making a nearby assertion able to fail and running the break. The audit's static reading had flagged none of the three. A break test per touched assertion finds what reading does not.
- **A PR may be mergeable before its session says so.** PRs #354, #356 and #358 were merged on their PR bodies and the orchestrator's own checks; the sessions' "ready" lines had not arrived, because the sessions had already gone on to their next unit. This saved waiting. It is safe only because the PR body carries all the evidence and the session opens the PR last.
- **A case comparison of tests that moved between packages needs both packages' logs on both sides.** For PR #390, which moved tests from `internal/alert` into `internal/alert/dsl`, a comparison made from the destination package's logs alone reported eight renames with no counterpart. With before and after logs of both packages and the rename map, it reported none removed.
- **A background command on this host is cut off after ten minutes.** A per-wave check of several packages, run one after another in a single background command, does not fit. The checks are split into sets that each finish inside the limit, and the result of every package is read from its own log, not from the command's exit.
- **An open product PR that nobody announced held 28 test files.** PR #409 (device-bound browser sessions) was opened during the fix half by a session that was not in contact with the campaign, and it changed the campaign's own test-server helper file. It was found only because a child's reviewer checked the open PRs for overlap. The orchestrator now lists the test files of every open PR to `dev` (`gh pr view <n> --json files`) when a child names its next unit, not only the files other sessions announce.
- **Rewriting a test that asserted only its own fake found a product defect.** The three lockout tests ran against a fake store that could not disagree with the manager. On the real store, a probe with a stored mixed-case address showed that the lockout never engages for a stored address with capital letters (`DECISIONS.md`, top section). The audit had ranked these tests as "cannot fail", which understated them: a fake that mirrors the code under test also hides what the real collaborator does.
- **A mutation chosen by reading the test can miss.** For PR #424 the first two break mutations (removing a sort in the hash computation) left both the old and the new test green, because three other places in the merge path impose the same order. The session reported the misses, found a mutation that makes the hash depend on arrival order, and ran it against both versions. A break test that passes is information about the code, and it is reported, not discarded.
- **Tests that cannot fail were written during the campaign too, and a second reader caught them.** In new helper tests: worker goroutines calling `t.Fatalf` (PR #446), a header set under a map key the adapter never produces, so the deletion it guarded against could not be detected (PR #447), a refusal test whose target failed at DNS, so a pass-through client would have passed (PR #420), and a function a corpus seed depends on with no direct test (PR #446). Each was found by the Codex review of the PR and shown red with a break before merge. The break-test rule applies to the campaign's own new tests as much as to the ones it strengthens.
- **The host paused for about two and a half hours and nothing said so.** The workstation slept from 12:20:53 to 14:45 UTC on 2026-12-14 (the System event log, read by another campaign's orchestrator: Kernel-Power 42, then the resume). No session acted in that time; a CI run that finished on GitHub at 12:26:40 was reported to the orchestrator's watch at 14:45. The app keeps the machine awake through a turn, and a wait on CI between turns does not count. The orchestrator noticed only from a merge timestamp. After any long silence it now reads the clock, the open PRs and the linked sessions' states before acting on what it believed was current, and tells the children that a timing which spans the gap is void.
- **The widest defect of the fix half was found by asking why a test printed log lines, not by the audit.** Asked to assess 79 printed lines in one test, the `api` session ran that test alone and then after its neighbour, and got 79 lines and none. The cause, a hand-made swap of the default logger that leaves the `log` package redirected, hides every later default-logger line of a test binary, and exists at 14 sites in 8 files. The audit had counted printed lines per package as "output that is not pristine"; a package whose output was being swallowed would have counted as clean. A count of zero lines is checked by running one known-noisy test last.
- **The orchestrator's own checkout was not `dev`.** Its branch carries only documents on an old base, so a search of its working tree for the pattern above listed sites that no longer exist and missed one that does. Searches for code are made against the fetched branch (`git grep <pattern> origin/dev`), never against the orchestrator's working tree.
- **The host slept a second time, and a merge the campaign was waiting for happened during it.** After the first sleep the orchestrator asked the app to keep the machine awake between turns; the request was refused by the app's permission check and left for the user. The host slept again from 15:47:40 to 20:13:41 UTC (the System event log, read by another campaign's orchestrator: Kernel-Power 42, sleep reason "System Idle"). PR #409, which held three of the `api` session's units, was merged on GitHub at 16:56 UTC, during the sleep. The orchestrator learned of the merge at 20:24, from the list of open pull requests after its own push failed in transit, so that session waited three and a half hours for a line. A campaign that waits on CI and on other sessions between turns needs the machine held awake by a setting the user makes at the start, and its first act after any silence is to list the open and recently merged pull requests.
- **A green CI step that finished very quickly was compared with the same step in a run without the change.** In PR #423's run the pinned vulnerability scanner installed in 1 s and scanned in 3 s. A scanner that cannot load the module can check nothing and still exit 0, so the step's log was read beside the log of a run that used the unpinned version: the same duration and the same result line. For a change to CI itself, "the job is green" is checked step by step, including that a step which was meant to stay (the one remaining `go vet`) ran.
- **A flaky test was fixed only after it was made to fail on purpose.** One test failed once in CI and 0 times in 3,000 local runs. Reading the Go source gave a cause; the fix waited until a trace hook (`httptrace`'s `PutIdleConn`) placed the offending close inside the suspected gap and failed 128 of 3,000 requests, and until 25,000 unmodified runs on Linux failed 4 times with the CI's error text. The same hook then served as a temporary probe at seven other sites, each shown failing before its fix and not after. The rule applied: no fix is merged for a cause that has not been reproduced.
- **A condition set on a refactor found an untested security check.** Putting every identity-provider mock on one signing key was a performance change. The orchestrator required a break showing the issuer tests still failed with the shared key; the break of the ID token's issuer check failed nothing, on the new code and on the old. The check had never been tested, and the change would have made it the only thing separating two mocks' tokens. Two tests were added in the same PR.
- **A strengthened test found a product defect, and the user decided the fix within minutes.** Running a path-traversal test against a real database instead of a server without one showed a 500 whose body carried the database's error text. The orchestrator confirmed the mechanism by reading, recorded two defects with a recommendation, and asked. The user approved; an idle session fixed it under TDD with a security review, and its own search showed the text had been logged nowhere, so the fix had to add the log line it removed from the response.
- **The orchestrator called a child's statement false because it had not seen the user say it.** The user can type into any child session. A child's PR said the user had approved it; the orchestrator, who had approved the same change itself, told the child to correct the attribution. The child quoted the user's words. The rule since: ask a child for the user's words and record them; a report is not false for being unseen.
- **A test compared a timer on one clock with a stopwatch on another.** A test required a 10 s database timeout to take at least 10 s by the test process's clock. After a host sleep the Docker VM's clock ran 1 to 5% fast, and the test failed on unchanged code; on a healthy host it had passed with 0.2% to spare. A 30 s comparison of the two clocks later read as equal and was wrong by 1%, which a second failed run showed. The test now reads both ends of the interval from the database's clock, with its bound unchanged. Lowering the bound was rejected as a weakened assertion.
- **A reviewer of a plan found a site that the search for it could not.** A search for `http.DefaultClient` listed the exposed sites; Astra, reviewing the plan for one of them, found a client built with no transport, which falls back to the default one and matches no such search.
- **The orchestrator's read of a PR found a helper merged an hour earlier.** Two PRs by one session each added a function that clones the default transport and closes it at cleanup, in the same package. The second PR was sent back to keep one.
- **Times were still written ahead of the clock.** In the last three hours the orchestrator wrote four more times from expectation instead of from `date -u`, one of them the time of the user's approval, which a child then copied into a PR body. Each was replaced by bounds read from the forge's timestamps.
- **A decision was overtaken four minutes after the read it rested on.** On 2026-12-25 the orchestrator decided to land a stalled draft's work in a successor pull request. The draft (PR #574) merged between that read and the child's first command. The child checked the draft's state before creating a branch, so nothing was duplicated. Every brief that acts on another session's pull request starts with "read its state now".
- **A pull request the campaign did not review was checked after it merged.** PR #574 changed about 50 test files in three packages. A child ran each package once on the commit before the merge and once on the merge commit, compared the cases by name (none removed) and ran three of the pull request's own breaks. That cost six whole-package runs and found two unrelated tests that fail only on the Windows host.
- **Simulating the other clock found more than the failing test.** To find every session test that depends on the database's clock agreeing with the host's, a child shifted the tests' time helper by two seconds in each direction and ran all 105 tests that use it. Two failed, one of which had never failed in a real run. To find every API test that depends on the process time zone, another child ran the package in a Tokyo zone and found a test that passed on an error it never checked.
- **A compiler check counted what a search by name could not.** Asked which store methods only tests call, a child renamed every public method in a scratch copy and restored only those the two binaries need to build. The answer was 33; a search by name had said 5.
- **A child chained a push to the check that should have gated it.** The open-pull-request check ran and the push followed in the same command, so a pull request opened beside another session's draft in the same file. The child reported it. The overlap was harmless and was accepted as a recorded exception (`DECISIONS.md`, D19), and the rule became: read the result, then push.
- **The orchestrator kept writing times ahead of the clock to the end.** On 2026-12-22 and 2026-12-25 it did so four more times, in messages to children and once in a results file. A rule that depends on remembering does not hold; the time has to come out of the command that writes the line.
