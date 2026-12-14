# Go API client wrapper: review fixes

> **Date:** 2026-12-14
> **Commits:** `2da6ec9a`..`3fe7815c` on `feat/api-client-wrapper` (pull request 395); `origin/dev` merged at `8aac8a16`
> **Plan:** `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 2: client wrapper". Follows `2026-12-14T0942Z-go-api-client-wrapper-transport-problems-retries-check-batching.md`; the decisions below replace that entry's on plain http to `localhost` and on `Result.Retried`.

## What was built

| Fix | Files | Description |
|---|---|---|
| Key redaction in errors | `redact.go`, `errors.go`, `problem.go`, `request.go` | Every error has the configured key replaced in its text, fields, headers, every fmt verb and JSON, also through wrapping errors. `RawBody` keeps the bytes as received. |
| Shape pass before decoding | `shape.go`, `check.go`, `operations.go` | A streaming token pass refuses members a case-insensitive decoder cannot tell apart, requires every member `openapi.json` requires (whoami and the whole check answer), and bounds the result count before the generated slice is built. Indexes are validated on decoded values, for the whole batch, before any state changes. |
| Contradictory verdicts | `check.go` | `not_affected` and `no_advisory_found` results that contradict their own data (per `setStatus` in `internal/check/evaluate.go`) leave the item unanswered with a decode cause. |
| Operation-aware busy waits | `request.go` | `check_busy` is waited for only by the check, `dry_run_busy` only by the two dry runs. |
| Literal loopback for http | `client.go` | Plain http only to `127.0.0.0/8` or `::1`; `localhost` needs https. |
| Unknown enums everywhere | `enums.go` | A reflective walk over every decoded response lists each value its generated type's `Valid` method does not know. |
| Direct transport | `client.go`, `request.go` | No `http.Client`: the `RoundTripper` is called directly, so a malformed `Location` is judged like any response. |
| Retry classification | `errors.go`, `request.go`, `check.go` | Connection retries only for refused, reset or aborted connections (syscall and Windows Sockets codes), EOF before an answer, or temporary DNS. A hook refusal is returned before any recovery rule. |
| Send counting | `request.go`, `check.go` | `Result.Sends`; `Retried` and `CheckRun.Retried` mean more than one send; `CheckRun.Requests` counts every send. |

## Key implementation decisions

- **A per-item fault does not stop the run.** A result that lacks a required member, or whose favourable verdict contradicts its data, leaves only its own item unanswered; a missing or null `index`, a case-variant name, a wrong result count or a differing threshold still fails the whole batch.
- **Required lists are hand-written and checked against `openapi.json`** by `TestObjectRulesMatchOpenAPI` (an internal test, since the rules are unexported). Each rule also lists the schema's optional members, so a member that differs only in case from a declared one is refused even when the declared one is absent.
- **Unknown enum values come from the generated `Valid` methods** through reflection, not from a second list. Unsupported entries follow struct field order.
- **Decoding stays outside the attempt's context.** It is bounded by the body's byte limit, and `encoding/json` does not observe a context.
- **Redaction wraps rather than replaces** the underlying error of a transport, decode or refused-attempt error, so `errors.Is` still reaches `context.Canceled` or a syscall code.

## Gotchas discovered

- **`http.Client` parses `Location` before `CheckRedirect` runs**, so even a refused redirect could turn into a transport error.
- **Windows reports socket errors as Windows Sockets codes** (10061, 10054, 10053), which `errors.Is(err, syscall.ECONNREFUSED)` does not match.
- **`testing/synctest` advances its fake clock when every goroutine blocks**, so a wait that ignored cancellation would still return; the test asserts that no bubble time passed.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/apiclient/...:** 0 issues.
- **Tests:** named runs per finding, red then green. Then one `go test -count=1 ./internal/apiclient/` after the last change and the `origin/dev` merge: 116 tests pass. `go test -count=1 -run '^TestAPIClientLinksNoServerPackage$' ./internal/apiclient/gen/`: passes. The real-clock cancellation test was also run once against a wait made to ignore cancellation, and failed as it should. No test starts a container, sleeps or opens a connection beyond `httptest` on loopback. The full suite was not run.
