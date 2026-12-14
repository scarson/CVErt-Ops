You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "Generated client". It adds a Go client for eighteen REST operations, generated from the committed OpenAPI document by a pinned generator, with tests that keep it in step with the document and prove the behaviours the hand-written wrapper (the next slice, not yours) will rely on.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never a whole package you did not create, never a whole test file unless every test in it is one you added or changed. Run tests by exact name. Every test in this slice is database-free and lives in a package you create (`internal/apiclient/gen`), so `go test -count=1 ./internal/apiclient/gen/` is allowed: every test in it is yours. No test of yours may start a container, and you run no test of `internal/api` or `internal/store` at all. One red run that shows the new tests fail for the right reason, one green run; do not rerun with nothing changed. Do not run frontend tests, `npm ci` or `npm install`. If Docker answers 500 or hangs, do NOT restart it; you should not need Docker, so report it and continue.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, the implementation log, the report format). Follow both; on test runs the rules file wins. Its sections 4 and 5 (spec regeneration and the spec guards) do not apply: you do not change `openapi.json` or anything in `internal/api`.
2. Authority, in this order:
   - `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 1: generated client". Build exactly that.
   - `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, section 9, the list "Facts about the generated client" (generator settings, the one overlay action, the tools module command, what links), and section 7 (dependency versions and what Sam accepted).
3. First commands: `git status`, `git fetch origin dev`, `git switch -c feat/generated-api-client origin/dev`. You do not need `web/dist`: nothing you build imports `web`.
4. The contract follow-ups pull request has merged into `dev` before you start, so `openapi.json` on `dev` carries the `uuid`, `date-time`, enum and `limit` changes the client is generated from.

## Requirements

Build the client plan's Slice 1 as written. The points below are where an implementer could go wrong; they add to the plan and do not replace it.

1. **Dependencies are pinned and already checked.** `github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen` at v2.9.0 as a `tool` directive in a new `tools/go.mod` (module `github.com/scarson/cvert-ops/tools`, the root module's Go version, not referenced from the root `go.mod`, no `go.work`). `github.com/oapi-codegen/runtime` at v1.10.0 in the root `go.mod`. Add nothing else by hand. After `go mod tidy` in each module, list in your report every module the root `go.mod` and `go.sum` gained, direct and indirect. The delivery plan's section 7 names the ones Sam accepted (`github.com/apapsch/go-jsonmerge/v2`, and `github.com/google/uuid` comes with the runtime). If the root module gains any other new module, stop and report before committing it: a new dependency needs a maintenance check under `CLAUDE.md`.
2. **No `output:` key in `oapi-codegen.yaml`.** The `//go:generate` line passes `-o client.gen.go`. The in-step test runs the same configuration without `-o` and reads the generated code from standard output, so it never writes into the checkout.
3. **Operation IDs.** The plan lists eighteen. Confirm each against `openapi.json` on your branch. If an ID in the plan does not exist, or two operations share one, stop and report; do not substitute.
4. **Line endings.** This checkout has `core.autocrlf=true`. Add the `.gitattributes` line that pins LF for `internal/apiclient/gen/client.gen.go` BEFORE the first `git add` of that file, and confirm with `git ls-files --eol internal/apiclient/gen/client.gen.go` that the index and the working tree both hold LF. The in-step test compares bytes.
5. **The in-step test always runs.** It must not skip when the generator is missing: `go tool -modfile=<tools/go.mod>` builds it from the module cache. It resolves `tools/go.mod` and `openapi.json` relative to the repository root, found from the test's own location, so it works from any worktree. First run downloads modules; that is expected. Give the test a failure message that names the command to regenerate (`go generate ./internal/apiclient/gen/`).
6. **Behaviour tests are assertions against an `httptest` server,** one per bullet of the plan's "Behaviour the wrapper relies on". They do not name the generated accessor for the default problem response (the agent guide slice changes those accessors), and they do not assert on any per-status problem accessor either. Fixtures are small hand-written JSON bodies that follow the schema in `openapi.json`; do not start the real server.
7. **Import boundary.** The `go list -deps` test covers `internal/apiclient/...` and fails if it reaches any server package of this repository or `database/sql` itself; `database/sql/driver` is allowed. Take the forbidden list from the 2026-11-13 design's section 7.3 (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`); if that list and the plan's examples differ, use the wider one and say so. Add the `depguard` rule for direct imports in `.golangci.yml` in the existing style, scoped to `internal/apiclient`.
8. **Rules file update.** Add to `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md`, section 4, a third regeneration step: after `openapi.json` changes, run `go generate ./internal/apiclient/gen/` and commit `client.gen.go`, and name the in-step test as the guard to run. One or two sentences.
9. **`CLAUDE.md`.** Add one line to the project layout list for `internal/apiclient/` and one for `tools/`, in the existing style. Nothing else in that file.
10. **CI.** Read `.github/workflows/ci.yml`. If its Go steps would not run `internal/apiclient/gen` tests, or if `go vet`, the linter or a "generated files are current" step would trip on the new `tools/` module, report what you found; change the workflow only if the change is one obvious line.
11. **Lint.** `golangci-lint run --allow-parallel-runners ./internal/apiclient/...`. Generated code may need the standard `// Code generated ... DO NOT EDIT.` header to be excluded by the linter; the generator writes it. Do not add `//nolint` to generated code.

## Not in this slice

The wrapper (`internal/apiclient` itself: transport, problems, retries, check batching), anything in `internal/api`, `openapi.json`, the frontend. Renaming response schemas. Any use of the generated `...WithResponse` parsers outside tests.

## Constraints

- If a fact in the plan's "Facts about the generated client" does not hold when you generate (a warning, a `"<nil>"` enum constant that survives the overlay, a union type, a call into the runtime's JSON merge), stop and report with the generator's output. Do not work around it.
- Commit small logical units; push; open a pull request into `dev` with `gh pr create --base dev`. Do NOT merge.

## Final report

As the rules file's section 7: pull request URL, branch, absolute worktree path, commits; each numbered requirement done, changed or not done with the reason; exact test commands and results; every module added to each `go.mod`; the generator's full output (warnings included); the size of `client.gen.go` in lines; decisions the brief left open; anything wrong you saw outside the task. End with `Full suite: not run since <sha>`.
