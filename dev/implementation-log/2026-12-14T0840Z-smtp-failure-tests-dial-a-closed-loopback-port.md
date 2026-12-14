# SMTP failure tests dial a closed loopback port

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-notify-smtp`
> **Context:** test-suite audit, alert-notify area, finding AN-20 in `dev/test-suite-audits/2026-12-14/inventory-internal-notify.md`. The fan-out-per-event work holds `worker_test.go` and `resolution_test.go`; that session agreed that these lines land first.

## What was built

| Test | File | Change |
|---|---|---|
| `TestWorker_EmailChannel_InvalidSMTP` | `internal/notify/worker_test.go` | SMTP host `127.0.0.1` on `closedPort(t)` in place of `192.0.2.1:25`; asserts `last_error` contains `dial tcp 127.0.0.1:<port>` |
| `TestWorker_EmailDigestBranch` | `internal/notify/worker_test.go` | same |
| `TestWorker_ResolutionEmailReachesSMTP` | `internal/notify/resolution_test.go` | same |

## Key implementation decisions

- **A failed dial to the configured SMTP address is asserted, not only the retry.** The match is on Go's `dial tcp 127.0.0.1:<port>` prefix, which does not depend on the operating system's error text; it accepts a timeout as well as a refusal. With only the status checks, a delivery that failed transiently for any other reason before reaching SMTP left the same `pending`, attempt 1 state and passed.
- **Helpers unchanged.** `closedPort` (`webhook_test.go`) and `scanDeliveryErrors` (`worker_test.go`) are used where they are; nothing moved, and nothing changed in `dispatcher_test.go` or `testhelpers_test.go`.
- **Port reuse accepted.** `closedPort` closes its listener before returning, so another process could take the port before the dial. The dial assertion makes any connection that succeeds fail the test, so the race cannot produce a false pass.
- **Astra review** (turn 9): approved. The diagnostic wording ("failed dial", not "refused dial") and the timing wording here follow its corrections.

## Gotchas discovered

- The first after-run showed 25.7 s per test, close to the 29.2 s before. Every parallel test waits for the shared Postgres container that the first `NewTestDB` starts, and that start took about 20 s on that run. Measured against a control test that does only database work (`TestRunClaimUntilAttempted_DeliveryAheadOfDatabaseClock`), the dial cost was about 14.7 s per test before the change; after it, the control shows no measurable added cost.

## Quality checks

- **Tests:** logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`. With the control test, on dev `79cc8a62`: the three take 21.04 to 21.08 s against the control's 6.37 s (`20261214T083421Z-notify-smtp-before-ctl.jsonl`). After: 6.10 to 6.12 s against 6.35 s (`20261214T083308Z-notify-smtp-after-ctl.jsonl`). Without the control: `...082831Z-notify-smtp-before.jsonl` and `...082954Z-notify-smtp-after.jsonl`. `diff-cases`: SAME.
- **Break tests** (each restored with `git checkout`):
  - Every email error permanent: all three red (`failed`, want `pending`).
  - Send error swallowed: all three red (`succeeded`, empty `last_error`).
  - A transient error before the dial: all three red, on the new assertion only. The status checks passed this break, so the tests could not catch it before.
- **golangci-lint** `--allow-parallel-runners ./internal/notify/...`: 0 issues.
