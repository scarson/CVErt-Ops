# API 5xx problems carry no error text, and null bytes are refused

> **Date:** 2026-12-14
> **Branch:** `claude/api-5xx-detail-null-byte`
> **Context:** a security defect found by the test-suite audit's api session. Record: `dev/test-suite-audits/2026-12-14/DECISIONS.md`, section "Security defect: a 500 response carries the internal error text, and a null byte in a CVE ID causes one". Sam approved three behaviours between 20:54 and 20:57 UTC: strip `errors[]` from every 5xx, log the dropped text with the request ID, and refuse a null byte in any path or query parameter with 400. Plan: `dev/plans/2026-12-14-api-5xx-detail-and-null-byte-plan.md`, reviewed in three Astra rounds.

## What was built

- **`serverProblemWithoutErrorText`** (`internal/api/openapi_spec.go`) is a huma response transformer, first in `newHumaConfig`'s `cfg.Transformers`. For a `*huma.ErrorModel` with a status of 500 or more and a non-empty `errors[]`, it returns a copy without `errors[]`. If any entry is non-nil, it also writes one ERROR record with the request's context, so the record carries `request_id`. The record holds each entry's message and location, never its value.
- **`rejectNullBytes`** (`internal/api/middleware_null_byte.go`), on the API router directly after `rejectMalformedQuery`, answers 400 with an untyped problem ("the request path or query holds a null byte") when the decoded path or any decoded query key or value holds a NUL byte.
- **The agent guide's untyped-400 row** (`docs/agents.md:309`) names the new cause.

## Key decisions

- **Before the change, a handler's plain error was logged nowhere.** huma writes it into the 500 and logs nothing, and no middleware logs 5xx responses. That is why the logging is part of the change.
  - How this was established: huma v2.41.0's handler-error path (`huma.go:1335-1348`) and `internal/api`'s middleware chain were read (`server.go:259-314`).
  - A search of the seven huma handler files found 55 plain-error returns, with no log of the same error in the four lines before any of them. A search of `internal/api` found three helpers that log an error and then return it, and none of them returns it as a plain error to a huma handler.
  - These are text searches. They found no case of logging twice, but they cannot prove there is none.
- **A transformer, not the error constructors.** The first plan wrapped `huma.NewError` and `huma.NewErrorWithContext`. Plan review showed why that fails: a handler that builds `huma.Error500InternalServerError(msg, err)` goes through `huma.NewError`, which has no request context, and huma then writes that `StatusError` directly. Every problem huma writes passes its transformers once, with the request context (`writeResponse`, `huma.go:771`).
- **Removal is separate from logging.** huma's constructor keeps a nil slot for each nil error, so `huma.Error500InternalServerError("internal error", nil)` used to send `"errors":[null]`.
- **The model is copied, not changed,** because a handler may return the same `StatusError` value again.
- **The 4xx paths and the chi writers are unchanged.** No chi handler writes `errors[]` on a 5xx, and every `huma.Error5xx` call in `internal/api` passes a fixed message and no error. So no route was meant to send error detail in a 5xx.

## What clients see

| Request | Before | After |
|---|---|---|
| `GET /api/v1/cves/CVE-2021-44228%00injected` | 500, `errors[0].message` = "get cve detail: ERROR: invalid byte sequence for encoding \"UTF8\": 0x00 (SQLSTATE 22021)" | 400, `detail` "the request path or query holds a null byte" |
| `GET /api/v1/cves?q=log4j%00x` | 500 ("list cves: store: search cves: ... 0x00 (SQLSTATE 22021)" in the record, observed with the transformer already in place) | 400, the same problem |
| `GET /api/v1/cves?q%00=log4j` | 200 | 400, the same problem |
| any huma 5xx built with an error | `errors[]` with the error's text | no `errors[]`; one ERROR record with `request_id` and the text |

## Quality checks

Runner `test-targeted`, named tests unless stated. Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

| Label | Tree | Result |
|---|---|---|
| `api5xx-red` | the new tests on unchanged production code | FAIL: the four 5xx tests (text in the body, no record; `"errors":[null]`), the 422 guard passes |
| `api5xx-green` | `64d751db` | PASS, 5 cases |
| `api5xx-break` | the transformer line removed | FAIL: the four 5xx tests, the 422 guard passes |
| `apinul-red` | pass-through stub | FAIL: 8 of 11 cases (the three middleware rows; path 500, query value 500, query key 200); the controls pass |
| `apinul-green` | `681629a6` | PASS, 11 cases |
| `apinul-break-query` | the query check removed | FAIL: the four query leaf cases and their two parents; the path cases pass |
| `api-break-only500`, `api-break-first-entry` | the transformer limited to status 500; logging only the first entry (after Astra's PR review, commit `d077f192`) | FAIL: only `TestServerErrorProblem_ServiceUnavailableLogsEveryEntry`, each time |
| `apinul-break-first-value` | only the first value of each query key checked | FAIL: only the repeated-value row of `TestRejectNullBytes` and its parent |
| `apinul-guide` | the guide edit | PASS, the 4 agent-guide cases |
| `api-new-race3`, `api-new-race3b` | the new tests, `--race --count 3`, before and after `d077f192` | PASS, 48 pass events (16 cases) and 54 (18 cases), three times each, no `DATA RACE` |
| `api-whole-fix` | `--whole-package` at `a93fa692` | 2431 cases: 2426 pass, 1 skip, 4 fail. The 4 failures are `TestDryRun_StatementTimeoutAnswersTimeLimit` (two subtests and their two parents), answering after 9.68 s for a 10 s statement timeout: the known fast Docker VM clock, red on unchanged dev too (it failed in the wave 5 base run). |

- **Case set:** `diff-cases` against the wave 5 whole-package run (`d6b1ea27`, an ancestor of this branch's base `c506a1a1`) shows 0 cases removed, 0 statuses changed and 42 added. 16 of those are this change's tests. The other 26 come from dev merges after `d6b1ea27`. `d077f192` adds two cases after that run (a test and a table row), for 18 in all; they passed in the targeted and race runs.
- **Lint:** `go vet ./internal/api/` exited 0, and `golangci-lint run --allow-parallel-runners ./internal/api/...` reported 0 issues.
- **Security review** (the project's `security-review` skill, run inline): 0 failures, 0 warnings. Note: the record holds each entry's message and location and the problem's detail verbatim, and leaves out only the entry's value. These strings are not sanitized further. In `internal/api` they are wrapped store or driver errors, and huma's own text, such as its body-read error (`huma.go:2318`). pgx's `Error()` carries the message and SQLSTATE, not the row values in `Detail`. Neither the review nor Astra found a secret in any of them.

## Gotchas

- The test-only operations are registered on the real server's huma API (`srv.humaAPI`) after `srv.Handler()` builds the router, so their requests pass every middleware a real request does.
- The bodies carry `$schema`: the schema-link transformer also runs on problems. The new transformer must come before it, while the body is still a `*huma.ErrorModel`.
- SCIM routes are under the API router, so a SCIM client that sends a null byte gets an RFC 9457 problem, not a SCIM error body. That is already the case for `rejectMalformedQuery`.
