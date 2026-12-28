# closedPort returns a port no test server can take

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-notify-closed-port`
> **Context:** test-suite audit, alert-notify area. Assigned by the orchestrator after a CI failure.

## What was built

| Change | File | Description |
|---|---|---|
| `closedPort` returns port 1 | `internal/notify/webhook_test.go` | The helper closed a listener and returned its port. A parallel test's httptest server could then be given that port before the dial, which succeeded: CI run 49246929596, job 151507086264, `TestSend_ErrorHidesURLPath/dial_refused` at `webhook_test.go:294`, "An error is expected but got nil". Port 1 is outside the ephemeral range of Linux (32768-60999 by default) and Windows (49152 and up), so no server bound to port 0 is given it. `TestSend_NetworkError` already dials it |
| `TestClosedPort_RefusesDials` | `internal/notify/webhook_test.go` | Checks on the platform the tests run on that a dial to the port fails |

The six callers keep calling `closedPort(t)`:
- `TestSend_ErrorHidesURLPath`
- `TestWorker_FailedDeliveryErrorHidesURLPath`
- `TestWorker_EmailChannel_InvalidSMTP`
- `TestWorker_EmailDigestBranch`
- `TestWorker_ResolutionEmailReachesSMTP`
- the new helper test

`worker_test.go` and `resolution_test.go`, which the fan-out work holds, are not changed.

## Key implementation decisions

- **Not a port held by a connected socket.** The first version kept the port as the local end of a connection the helper held open, and its test also asserted that a listener could not bind the port. On Windows the bind succeeded (`20261214T085449Z-closedport-after.jsonl`), so the guarantee did not hold on every platform. That version is replaced in `5ffd7b55`.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **Tests:** the six tests under `--race --count 20`: PASS, 20 passes each (`20261214T085542Z-closedport-race20.jsonl`).
- **diff-cases** against dev `515d74ef` (`...085658Z-closedport-before.jsonl`): 0 removed, 0 changed, 1 added (the helper test).
- **Break:** `closedPort` returns the port of a live httptest server. All six tests go red:
  - the dial succeeds;
  - the webhook errors are empty;
  - each SMTP `last_error` is a read timeout instead of a failed dial.
- **golangci-lint** `--allow-parallel-runners ./internal/notify/...`: 0 issues.
