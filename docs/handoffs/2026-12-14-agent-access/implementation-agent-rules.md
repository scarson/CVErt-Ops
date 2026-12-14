# Common rules for implementation agents (CVErt-Ops agent-access work, 2026-12-14)

You work for an orchestrator session that owns planning and landing. Sam is the project owner. Read `CLAUDE.md` at the repository root before anything else and follow it. Where this file and `CLAUDE.md` differ on test runs, this file wins: Sam set the test budget below for this work.

## 1. Test budget (strict; Sam's instruction)

Dozens of agents share this machine and one Docker engine.

- Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy".
- NEVER run the full suite (`go test ./...`), never a whole package (`go test ./internal/api/`), and never a whole test file's worth of tests unless every test in it is one you added or changed.
- Run tests by exact name: `go test -count=1 -run '^(TestA|TestB)$' ./internal/api/`. Subtests by `-run '^TestA$/^subtest name$'` when that is enough.
- A `go test` invocation of a package that uses `testutil.NewTestDB` (such as `internal/api` and `internal/store`) starts a PostgreSQL container when the first selected test calls `NewTestDB`; an invocation that selects only database-free tests starts none and needs no Docker. Batch your named tests into as few invocations as you can. TDD still applies: one failing run that shows the new tests fail for the right reason, then the passing run. Do not rerun with nothing changed.
- Pure unit tests that need no database: prefer them where they prove the behaviour, and say in your report which tests needed a container.
- Capture output: `go test ... 2>&1 | tee test-run.log` (do not commit the log) and read the log rather than rerunning.
- Pull requests into `dev` get CI on GitHub's runners (since 2026-12-14), which runs the whole suite off this machine. That does not widen what you run here. Still run, once, at the end, by name, the spec and inventory guards that your change can break (they need no database unless noted in section 5): a red CI run costs a review round. After you open the pull request, do not wait for CI and do not poll it; say in your report that it was pending. The orchestrator reads the result and comes back to you if a check fails.
- If Docker answers `500 Internal Server Error` or hangs, do NOT restart Docker and do not disable Ryuk. Stop and report it. If a testcontainers reaper error appears (`unexpected container status`), rerun that one invocation once, and report it.
- Do not run frontend test suites. Do not run `npm ci` or `npm install`.

## 2. Worktree and git

- You are in an isolated git worktree of `C:\Users\Sam\Code\CVErt-Ops`. Work only there. Never `cd` to another checkout and never edit files outside your worktree.
- First commands: `git status`, then `git fetch origin dev`, then `git switch -c <your branch> origin/dev`.
- Run each git command alone, as a plain command from the worktree root. No `cd x && git ...`, no chained commands that include git, no `for` loops or heredocs around git.
- `web/dist` is git-ignored and `internal/api` will not build without it: `cp -r /c/Users/Sam/Code/CVErt-Ops/web/dist web/dist` (never commit it).
- Read code only inside your own worktree. `.claude\worktrees\` holds many other checkouts of this repository at older commits, and a search started from the repository root or from that directory returns their stale files.
- Your scratch directory is shared with the other agents of the orchestrating session. Keep scratch files (test logs, a draft pull request body) in a private subfolder named for your slice: on 2026-12-14 one agent's draft pull request body was overwritten there by another's.
- Never use `git stash`. Never `git add -A` without a `git status` first. Never skip a hook.
- Commit small logical units. End each commit message with the Co-Authored-By attribution line your own session instructions give you.
- Push your branch and open a pull request into `dev` with `gh pr create --base dev`. Body: what changed and why, the exact test commands you ran and their results, anything not verified. End the body with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`. Do NOT merge. The orchestrator runs the review and lands it.

## 3. Engineering rules that matter most here

- TDD for every behaviour change: failing test first, see it fail, then the code.
- Smallest reasonable change. No refactoring beyond the task. Match the surrounding style.
- The application has no users besides its developers: no backward compatibility shims.
- New files start with two `ABOUTME: ` comment lines. Comments describe the code as it is: never "new", "old", "now", "previously".
- Problem type URIs use the form `urn:cvert:error:<snake_case>`; declare each constant in the handler file it belongs to, with a comment saying what the caller should do on it.
- Persistent text (code comments, commit messages, the PR body, log entries) must not carry session shorthand such as "wave 1", "agent B", "PR C" or "finding 1.6". Say the thing in plain words.
- Other agents are changing other handler files of `internal/api` in other worktrees right now. Stay inside the files your brief gives you. In shared files (`internal/api/openapi_spec.go`, `openapi_security.go`, `key_scope.go`, `server.go`) touch only the lines for your operations and do not reformat anything else.
- If the code shows that a requirement in your brief is wrong, unsafe or much larger than it looks, STOP that item and report it; do not improvise a different design. Finish the other items.
- Something broken that is outside your task: do not fix it; report it at the end.

## 4. Spec artifacts (when you change anything the OpenAPI document shows)

From the worktree root:

1. `GENERATE_OPENAPI=1 go test -count=1 -run '^TestOpenAPISpec$' ./internal/api/` (rewrites `openapi.json`).
2. `/c/Users/Sam/Code/CVErt-Ops/web/node_modules/.bin/openapi-typescript openapi.json -o web/src/lib/api/schema.d.ts`
3. `go generate ./internal/apiclient/gen/` (rewrites the Go client from `openapi.json`) and commit `internal/apiclient/gen/client.gen.go` with the spec. The guard is `go test -count=1 -run '^TestClientInStep$' ./internal/apiclient/gen/`, which needs no database.
4. `git diff --ignore-cr-at-eol --stat` and read the diff of all three files: it must hold only your changes. If `schema.d.ts` shows unrelated churn (a different generator version), restore it with `git checkout -- web/src/lib/api/schema.d.ts` and report that it needs regenerating.

Another agent's pull request may land first and conflict in these three generated files. The orchestrator will then ask you to merge `origin/dev` and regenerate; do not pre-empt that.

## 5. Guards to run once at the end, by name

A change to anything the spec or the router shows runs these five, none of which starts a database container: `TestOpenAPISpec` (drift against `openapi.json`) and `TestOpenAPISpec_MatchesRoutes` in `internal/api/openapi_test.go`, `TestOpenAPISecurity_TableCoversEveryOperation` in `internal/api/openapi_security_test.go`, `TestKeyScopeRouteInventory` in `internal/api/key_scope_inventory_test.go`, and `TestResponseEncoding` in `internal/api/response_encoding_test.go`. A change that adds a route that is in the OpenAPI document also runs `TestOpenAPISecurity_MatchesEnforcement`, which needs the database and proves the declared access is the enforced one; it walks the document's operations, public ones included. `GENERATE_OPENAPI` must be unset for the drift test: any non-empty value, `0` included, makes it rewrite the file. Run them in ONE invocation together with your own tests where possible. Also `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/...` limited to the packages you changed (static analysis; allowed).

## 6. Implementation log

After your last commit, add one entry file under `dev/implementation-log/` named as `dev/implementation-log/README.md` says (UTC timestamp from `date -u +%Y-%m-%dT%H%MZ`), using the section template in `.claude/skills/implementation-log/SKILL.md`. Commit it.

## 7. Final report (your last message)

- Pull request URL, branch name, absolute worktree path, commit list.
- Each requirement of your brief: done, changed (how and why), or not done (why).
- Exact test commands run and their results, and which tests exist but were deliberately not run.
- Decisions you made that the brief left open.
- Anything you saw that looks wrong outside your task.
