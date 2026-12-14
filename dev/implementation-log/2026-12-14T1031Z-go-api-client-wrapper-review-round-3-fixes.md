# Go API client wrapper: review round 3 fixes

> **Date:** 2026-12-14
> **Commits:** `e1264fc0`, `be93f8d1` on `feat/api-client-wrapper` (pull request 395); `dev` not merged (no change to `openapi.json`, `internal/apiclient`, `go.mod`, `go.sum` or `.golangci.yml`)
> **Plan:** `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 2: client wrapper". Follows `2026-12-14T1023Z-go-api-client-wrapper-review-round-2-fixes.md`.

## What was built

| Fix | Files | Description |
|---|---|---|
| Result count from the decoded results | `shape.go`, `check.go` | The decoded result count must equal the items sent. Member names that are empty or hold `.`, `[` or `]` are walked with no rule, so no member takes another position's rules. The item count is set once. A last check leaves any item in neither list unanswered and stops the run. |
| Reason counts | `check.go` | A result's `cannot_evaluate_by_reason` counts must sum to its `cannot_evaluate`, for every status. |

## Gotchas discovered

- **`joinPath("", "")` is the root pattern.** A root member with an empty name was walked as a second copy of the root, and its `results` array replaced the count of the real one. The decoder ignores that member, so the two passes disagreed.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/apiclient/...:** 0 issues.
- **Tests:** the new and changed tests by name, red then green; the settle check was also break-tested. Then one `go test -count=1 ./internal/apiclient/`: 126 tests pass. The full suite was not run.
