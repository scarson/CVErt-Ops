# Alert rechecks and package names

## What was built

| Feature | Files | Description |
|---|---|---|
| Package naming during an event write | `internal/store/alert_event_recheck_test.go` | Checks that a fire eligible for delivery requests package names and that a resolution, a suspended page and a suppressed single fire skip them. |
| Order of watchlist reads | `internal/alert/watchlist_version_interleaving_test.go` | Distinguishes the initial evaluation from the delivery recheck in the query hook's comment. |

## Key decisions

The store test observes the request at the recheck boundary. Inspecting only the stored payload would miss unnecessary work because a suppressed fire discards that payload. The evaluator tests cover the package queries and the resulting message.

## Quality checks

- A temporary Go overlay inverted the naming decisions. All four assertions in `TestAlertRecheck_Outcomes` failed as expected.
- `go test ./... -count=1 -timeout=600s` passed all 52 packages with tests. The Windows run used Git Bash for the migration script and `GOMAXPROCS=6` to limit concurrent socket use after a loopback bind failure. The affected Red Hat feed test also passed ten times in isolation.
- `go build ./...` passed and `golangci-lint run` reported zero issues.
