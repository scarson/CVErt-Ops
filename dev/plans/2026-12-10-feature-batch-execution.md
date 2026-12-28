# Execution protocol for the 2026-12-10 feature plans

Date: 2026-12-10. Author: Claude (coordinator session), for Sam.

Six feature plans are executed by separate agent sessions, one plan each, coordinated by one session that merges their pull requests. This file is the protocol every executing session follows. The plans:

| Plan | Migration | Runs in | Depends on |
|---|---|---|---|
| `2026-12-10-kev-first-class-fields-plan.md` (CISA KEV ransomware use, date added, due date as CVE fields) | 000066 | wave 1 | — |
| `2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope) | 000067 | wave 1 | — |
| `2026-12-10-slack-webhook-format-plan.md` (Slack message format for webhook channels) | 000068 | wave 1 | — |
| `2026-12-10-dry-run-lookback-plan.md` (alert-rule dry-run with a look-back window, saved and unsaved rules) | none | wave 2 | — |
| `2026-12-10-version-check-exploitation-tiers-plan.md` (priority tiers and exploit-data freshness on version-check results) | none | wave 2 | KEV fields plan merged |
| `2026-12-10-distribution-fix-status-plan.md` (fix status per distribution release) | 000069 | wave 2 | — |

## 1. Workflow per session

1. Work in your own git worktree, on a branch cut from local `dev`. Before building or testing, copy the SPA build: from the worktree root, `cp -r ../../../web/dist web/dist` (CLAUDE.md, "Worktree base branch").
2. Execute the plan with the `superpowers:subagent-driven-development` skill: one implementer subagent per plan task, test-first, each followed by its spec and code-quality reviews. The plan's tasks are the task list.
3. Follow CLAUDE.md throughout: TDD, `ABOUTME:` headers on new code files, small commits, an entry in `dev/implementation-log/` per commit, the pitfall and security skills the plan names.
4. Tests: run the tests that cover each change while working. Other sessions run Docker-backed tests at the same time, so keep runs narrow (`-run`, package-scoped). Run the full suite, `go test ./... -count=1 -timeout=600s 2>&1 | tee test-run.log`, at the **final merge candidate**: after the last rebase and the last review fix, on the exact head you report. A full run on an earlier head does not count once the head has changed by a rebase or a code change (a docs-only change does not need a rerun). For a reaper failure in one package during the full run, apply the global rule (rerun that package alone and report the rerun).
5. Lint: `golangci-lint run --allow-parallel-runners`; frontend changes also `cd web && npm run lint && npm run type-check && npm run test:unit`.
6. Before opening the pull request, and again after any later rebase: `git fetch origin`, rebase on `origin/dev`, and then:
   - **Migration number.** Your migration number must be above the highest migration on `origin/dev`. If it is not (another plan's migration took yours, or a higher one landed), renumber yours to the next free number. golang-migrate skips a lower-numbered migration added after a higher one has run, so this is not optional.
   - **Regenerate from the rebased tree:** `sqlc generate` (follow the CRLF rule for generated files), the served OpenAPI document and `web/src/lib/api/schema.d.ts` if your change touches the API, so generated files include both your change and what landed before you.
   - Rerun the affected tests, and check `git diff origin/dev --stat` for unexpected deletions.
   - **Scoped-key route inventory.** If `origin/dev` contains the scoped API key work (`internal/api/key_scope.go` and its route inventory test) and your change adds routes, add each route to the inventory with the disposition your plan gives. If your plan gives none, use `deny` and say so in the pull request.
7. Push the branch and open a pull request to `dev` with `gh pr create --base dev`. The description names the plan file, summarises what was built, lists anything the plan asked for that was not built and why, and gives the test results (`Full suite: passed at <sha>`).
8. Run the codex review rounds (section 2), fix what they find, then report to the coordinator (section 3). **Do not merge.** The coordinator merges, in ascending migration order, and may ask you to rebase after another pull request merges (repeat step 6 and the full run at the new head).

## 2. Codex pull-request review rounds

Up to three rounds per pull request. The codex review is the review of record for these pull requests.

**Brief.** Write `codex-review-brief.md` in a scratch directory outside the worktree, containing:

> You are reviewing pull request <number> in this repository (CVErt Ops: Go 1.27, PostgreSQL, sqlc + squirrel, huma + chi, Vue 3). The change is `git diff origin/dev...HEAD`; the plan it implements is `dev/plans/<plan file>`. Read CLAUDE.md for project rules. Do not edit, create or delete files in the repository. You may run `go build ./...`, `go vet ./...` and targeted `go test -run <Name> ./<package>` for tests the diff adds or changes; do not run the full suite or `docker` commands. Report defects only: wrong behaviour, missing tests for new behaviour, security or tenant-isolation gaps, plan requirements not met, project rules broken. No style preferences. End with:
>
> ## Findings
> - [blocking|should-fix|nit] <finding with file:line and the fix you recommend>
>
> or `## Findings` followed by `- none`.

(For round 2 and 3, add: "Earlier rounds reported these findings, now addressed in commits <shas>: <list>. Check the fixes and look for new defects.")

**Run** it from a script file (the Bash tool refuses complex inline codex commands), from your worktree root, in the background:

```bash
codex exec --yolo --output-last-message "<scratch>/round-N.md" - < "<scratch>/codex-review-brief.md" > "<scratch>/round-N.log" 2>&1
echo "exit=$?" >> "<scratch>/round-N.log"
```

**Count a round as finished only** when the log ends with `exit=0` and the report holds a `## Findings` block written after the last `tokens used` line of the log. Any other ending (for example `Selected model is at capacity`, or a cybersecurity content flag) is a dead round: it does not count toward the three; relaunch the same brief after a few minutes. If a content flag recurs, reword the brief as defensive verification without "attack" wording.

**After every round**, find the `%TEMP%` directories the log names as the reviewer's scratch, confirm each belongs to this review and holds no reparse points, and remove it with `Remove-Item -Recurse -Force` from the PowerShell tool.

**Between rounds**, fix every `blocking` and `should-fix` finding test-first (or, if you judge a finding wrong, write down why in the pull request thread), push, and run the next round. `nit` findings are optional. Stop when a round reports no `blocking` or `should-fix` findings, or after round 3.

## 3. Report to the coordinator

End your session's work with a short report: pull request number and URL, branch, head SHA, full-suite result at that SHA, each codex round's outcome (finding counts by severity, what you fixed, anything you declined and why), and anything left undone. If you are blocked (Docker down, a design question the plan does not answer, a failing test you cannot trace), stop and say so instead of working around it.
