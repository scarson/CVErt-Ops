# Delivery worker test client off the shared default transport

## What was built

| Item | Description |
|---|---|
| `internal/api/deliveries_test.go` | `newDeliveryTestClient(t)`: a 5 s-timeout `http.Client` whose transport is its own clone of `http.DefaultTransport`, closed in `t.Cleanup`. `TestRotateAndReplay_RecoversChannel` gives it to its notification worker, in place of `&http.Client{Timeout: 5 * time.Second}`. That client had a nil transport, which falls back to the default transport (`net/http/client.go:206-211`). `internal/notify` is unchanged. |

## Key decisions

- **Added to PR #489 on the orchestrator's instruction**, after Astra's plan review (turn 32) found the site.
  - The test is parallel. The worker keeps the client and sends webhooks with it (`internal/notify/worker.go:94-96,337-341`, `webhook.go:117-149`). Its receiver, `newSignedReceiver`, answers 200 with no body.
  - So another test's server close could break a send, as in the SCIM tests.
- **The probe** calls the production `notify.Send` with `newDeliveryTestClient(t)`, so it exercises the real send path and the test's real client. The test body itself cannot be driven in a loop. The helper's body was the only change between the two runs.

## Quality checks

- **Probe.** Temporary and serial, never committed, then removed. 500 `notify.Send` calls to a bodyless 200 receiver, under a `PutIdleConn(nil)` trace hook that closes `http.DefaultTransport`'s idle connections.
  - **Before**, the helper returning the original nil-transport client (`api-dt-deliv-probe-before`): 61 of 500 sends fail with `CloseIdleConnections called`, no other error, and the hook runs 500 times.
  - **After** (`api-dt-deliv-probe-after`): 0 of 500, no other error, and the hook runs 500 times.
- **Case set** (`api-dt-deliv-names.txt`: the test and the control `TestRoleRecompute_SingleGroup`).
  - Before: `api-dt-deliv-before`, on a detached worktree at `dfc17d1b`, since removed.
  - After: `api-dt-deliv-after`.
  - `STATUS: PASS`, `CASES: 4` each; `diff-cases` SAME.
- **Race** (`api-dt-deliv-race3`, `--count 3 --race`): 12 passes (3 × 4); no `DATA RACE`.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
