You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "Client wrapper", the hand-written package `internal/apiclient` over the generated client in `internal/apiclient/gen`. It owns transport, structured problem errors, retries and waits, and check batching. Two later programs use it and nothing else to reach the API: the MCP server and the `cvert` command line. Neither exists yet.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never a whole package you did not create, never a whole test file unless every test in it is one you added or changed. Run tests by exact name while you work on one behaviour. Every test in this slice is database-free and lives in a package this work created, so a run of `go test -count=1 ./internal/apiclient/` is allowed at the end, once, because every test in it is yours; while working, run the tests of the behaviour you are on, by name. No test of yours may start a container, sleep, or open a network connection beyond `httptest` on loopback. You run no test of `internal/api` or `internal/store` at all. Do not rerun with nothing changed. Do not run frontend tests, `npm ci` or `npm install`. You should not need Docker; if something asks for it, stop and report.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, the implementation log, the report format). Its sections 4 and 5 (spec regeneration and the spec guards) do not apply: you change neither `openapi.json` nor `internal/api`.
2. Authority, in this order. Where two differ, the earlier in this list wins, and you report the difference:
   - `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 2: client wrapper", all of it, including its "Tests" list and "Not in this slice".
   - `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: section 4 (rules every client slice follows) and section 9's list "Facts about the generated client".
   - `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, the sections the client plan cites (4.2, 5.1, 5.5, 6.2, 6.3), for detail the client plan refers to.
   - `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-003.reply.md`, section "Missing": seven things the MCP server needs from the wrapper. Each is already in the client plan; read the list to understand why a rule exists.
3. Your starting branch is given in the message that sent you this brief. The generated client may still be in review when you start, so you branch from its branch, not from `dev`. If the orchestrator later tells you the generated client merged, merge `origin/dev` into your branch; do not rebase.
4. Read `internal/apiclient/gen/client.gen.go` for the method and type names before designing anything, and the generated client's own tests for the behaviours they prove.

## Requirements

Build the client plan's Slice 2 as written, test first for each behaviour. The points below are where an implementer could go wrong; they add to the plan and do not replace it.

1. **Work in this order,** committing after each: construction and URL rules; one request (bounded read, raw bytes kept, no redirect, no cookie); problems and the recovery predicates; the client error types; `Policy`, `Execution` and the pre-attempt hook; retry and wait rules with the injected clock; the operation methods; check batching and the merged result. Each step is usable and tested before the next starts.
2. **The key is a secret.** It never appears in an error string, a `String()` or `GoString()` result, a `%v` or `%+v` formatting of the configuration, the client or any error, or a JSON encoding. Test each of those with a recognisable fake key and a search of the output. The key format check accepts what `internal/auth` issues: read how a key is recognised there and copy the rule, but do not import `internal/auth` (the import boundary test forbids server packages); state the rule's source in a comment.
3. **Bodies.** Call the generated methods that return `*http.Response`. Read through a reader bounded at the limit plus one byte, so an over-limit body is an explicit error and never a decoded prefix. Close the body on every path. Keep the raw bytes on the result and on the problem. Export the two byte limits as constants: the MCP endpoint's in-process transport reads the larger one to cap what a handler may write, and relies on your bounded read to report the overflow (a body of exactly the limit plus one byte must give the over-limit error, and that error must never lead to a second attempt).
4. **A `*Problem` is built from the status and the raw body,** by content type, for any status of 400 or above; HTML, empty and malformed bodies still yield one. A predicate is true only when the status and the problem type both match. Take each problem type string from the constant in `internal/api` that declares it, by reading the file and copying the string into a constant of your own with a comment naming the source; a test in `internal/api` that the two stay equal is NOT yours to write (the MCP slice, which imports both, adds it). What you can test without importing a server package: the committed `openapi.json` at the repository root names problem types in its operation text. Add one database-free test that reads that file and asserts each copied string occurs in it. A type the document does not name goes in an explicit exception list in the test, with a comment naming the handler file that declares it; list those in your report. The test then fails when the server renames a type the document publishes. List the copied constants in your report.
5. **No shared mutable response state** on the client. A test runs concurrent calls on one client against a server that answers each differently and checks that each caller gets its own status, request ID and body.
6. **Waits never sleep in tests.** The clock and the jitter source are injected. Attempts are bounded by count as well as by time. Cancelling the context during a wait returns promptly with the context's error and spends no further attempt.
7. **Retry of a failed connection** happens at most once, only when no response was received, the context is live and the request body can be replayed, and only for the methods the plan lists. A write whose response failed to decode is never sent again.
8. **Replace lists.** A nil `items` or `cve_ids` is refused locally with an error that says an explicitly empty list is needed to clear. An empty non-nil list is sent as `[]`. Test both, and test that the refused call sent no request.
9. **Check batching.** The merged result follows the plan's table row by row; write one test per row. A 200 whose results have missing or duplicate indexes is a client error. With no answered batch, the exploit and threshold fields are absent. The time-limit split allowance is tracked per branch of the split tree.
10. **Validation of success bodies** is limited to the fields the plan names. An unknown enum value is kept as received and reported as unsupported through an explicit accessor or error; it is never mapped to a favourable value.
11. **Import boundary.** The generated client slice added a `go list -deps` test and a `depguard` rule covering `internal/apiclient/...`. Your package must pass both; run that one test by name at the end.
12. **Lint.** `golangci-lint run --allow-parallel-runners ./internal/apiclient/...`.

## Not in this slice

Everything the plan lists under "Not in this slice": Trivy input, output formatting, exit codes, the in-process `RoundTripper` (it lives in `internal/api` and is built with the MCP endpoint). Pacing: you ship the pre-attempt hook and no scheduler. Any change to `internal/apiclient/gen`, `openapi.json` or `internal/api`. Any new module: the wrapper uses the standard library, the generated client and its runtime only. If you think you need another dependency, stop and report.

## Constraints

- If a rule in the plan cannot be built as written against the generated client (a method that is missing, a type that makes a rule impossible), stop that item and report with the generated signature. Do not edit the generated code or its configuration.
- Commit small logical units; push; open a pull request with `gh pr create`, base as the dispatch message says. Do NOT merge.

## Final report

As the rules file's section 7: pull request URL, branch, absolute worktree path, commits; each numbered requirement done, changed or not done with the reason; exact test commands and results; the problem type constants copied and their source files; the exported surface of the package as a list of types and functions with one line each (the MCP plan is written against it); decisions the brief left open; anything wrong you saw outside the task. End with `Full suite: not run since <sha>`.
