# Set up the test-suite audit campaign

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none yet. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Campaign rules | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` | Scope, test-run discipline on the shared Docker host, what a fix PR must show (test-case set by name and status, break test, timing), phases from inventory to fixes |
| Audit index | `dev/test-suite-audits/2026-12-14/README.md` | Area table and owners, whole-suite counts with the commands that produce them, inventory template |
| Decision log | `dev/test-suite-audits/2026-12-14/DECISIONS.md` | Decisions D1 to D5: coordination with other sessions, the five-area split, Vitest depth, what the measurements can show, the merge gate |
| Checkpoint | `docs/handoffs/2026-12-14-test-suite-audit-campaign-handoff.md` | State after scoping: child sessions, Codex sessions, baseline run, what is pending |

No code or test changed.

## Key implementation decisions

- **One owner per file-disjoint area, through every phase.** The desktop app starts sessions only in a turn the user's message began, so the five child sessions were started at once and receive later phases as messages.
- **`internal/testutil` has a single owner.** The other areas request helpers instead of adding their own.
- **Counts come from `go test -list`, not from `grep`.** The default build has 3,685 top-level tests and 1 fuzz target in 40 packages. A `grep` for `func Test` gives 3,710 because it counts each `TestMain` and the tests behind the `keptingest` build tag.

## Gotchas discovered

- **A new worktree needs `web/dist` and `web/node_modules`.** `go list ./...` printed one line (the embed error) until `web/dist` was copied from the main checkout, and Vitest needs `npm ci` in `web/`.
- **`tee` into a directory that does not exist** printed an error and the pipeline went on, so the Vitest run finished without its text log. The JSON report was written, because Vitest creates the directory for `--outputFile`.

## Quality checks

- **Tests:** none run for this commit (documents only). The Vitest suite was run once for the baseline: 50 files, 696 tests passed, 17.95 s.
- **golangci-lint:** not run (no Go file changed).
