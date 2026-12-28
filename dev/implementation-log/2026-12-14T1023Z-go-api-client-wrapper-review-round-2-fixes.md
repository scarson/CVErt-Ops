# Go API client wrapper: review round 2 fixes

> **Date:** 2026-12-14
> **Commits:** `4a7eabb1`..`df009b46` on `feat/api-client-wrapper` (pull request 395); `dev` not merged (no change to `openapi.json`, `internal/apiclient`, `go.mod`, `go.sum` or `.golangci.yml` since the last merge)
> **Plan:** `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 2: client wrapper". Follows `2026-12-14T1010Z-go-api-client-wrapper-review-fixes.md`; the stop rule below replaces that entry's "a per-item fault does not stop the run".

## What was built

| Fix | Files | Description |
|---|---|---|
| Null objects | `shape.go` | The body must be an object; an entry of an array of objects must be an object; a value at a ruled position must be an object or an allowed null. |
| Stop on a refused result | `check.go` | A refused result stops the run with a `DecodeError`; the batch's valid results are kept; metadata is merged only from a batch with an accepted result. |
| More impossible answers | `check.go` | Negative counts, and favourable verdicts with an item error or `advisories_truncated`, are refused. |
| Nested list bounds | `shape.go`, `check.go` | At most 100 advisories per result and 20 matched ranges per advisory, refused before the excess entry is read. |
| Top-level problems only | `check.go`, `request.go` | Split and wait rules read only a `*Problem` returned by response judgement. |
| Redaction boundary | `doc.go`, accessor comments | What the redactor covers and what callers must not log. |

## Key implementation decisions

- **A malformed 200 stops the check run**, whether the whole body or some results are refused. The batch's valid results are kept; each refused item has its own decode cause; items of unsent batches are unanswered and not sent. `CheckComponents` therefore returns a non-nil `*DecodeError` where it used to return nil with unanswered items.
- **A list over its bound fails the whole batch.** The pass stops at the excess entry, so the batch is not decoded and no sibling is kept.
- **The copied list limits are checked against the server's source.** `maxListedAdvisories` and `maxMatchedRanges` are unexported in `internal/check`; `TestCheckListLimitsMatchServer` reads their literals from `internal/check/evaluate.go` with `go/parser`, without importing the package.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/apiclient/...:** 0 issues.
- **Tests:** named runs per finding, red then green. Then one `go test -count=1 ./internal/apiclient/`: 124 tests pass. `go test -count=1 -run '^TestAPIClientLinksNoServerPackage$' ./internal/apiclient/gen/`: passes. No test starts a container, sleeps or opens a connection beyond `httptest` on loopback. The full suite was not run.
