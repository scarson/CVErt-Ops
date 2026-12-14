# Secure writer tests assert their drop records

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-secure-logs`
> **Plan:** `dev/plans/2026-12-14-test-audit-secure-logs-dsl-tables.md`, Phase 1 (test-suite audit findings AN-50, AN-52)

## What was built

| Test | Change |
|---|---|
| The five `EventWriter` tests (`internal/secure/writer_test.go`) | Capture the default logger (`captureWriterLog`). `checkWriterLog` runs after `Stop` and before any count, and fails the test on a WARN or ERROR record it does not name: a failed insert, a recovered panic, a drain timeout |
| `TestSecurityEventWriter_RateLimitsWrites` | Asserts 5 rate-limited WARN records, each with the event type and address |
| `TestSecurityEventWriter_SetSyslogRaceSafe` | Had no assertion beyond the race detector. It now asserts that rate-limited records + at-capacity records + stored rows = 1,000 writes, and at least one stored row. No exact 990: the limiter's window can roll over |
| `TestEventWriter_BoundedConcurrency` | Asserts at-capacity records + stored rows = 100 writes, at least one drop, and each drop record's event type. Its locking connection is released on every path through one idempotent helper that keeps the rollback assertion. It stays serial: it reads `runtime.NumGoroutine()` |
| The eight `SyslogWriter` tests (`syslog_test.go`) | `t.Parallel()`; they use no logger |

## Key implementation decisions

- **No production change.** The orchestrator ruled out a logger on `EventWriter` (DECISIONS.md, production changes, row 5). The writer tests were serial already, which `CaptureDefaultLog` requires.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **Tests:** the 13 tests through `test-targeted`:
  - before, on dev `048574ec`: PASS, package 7.08 s, 1,045 writer log lines in the output (`20261214T090314Z-secure-logs-before.jsonl`);
  - after: PASS, 8.63 s, 0 lines (`...090934Z-secure-logs-after.jsonl`).
  - The time is mostly the container start.
- **diff-cases:** SAME. **`--race --count 3`:** PASS (`...091045Z-secure-logs-race3.jsonl`).
- **Break tests** (each restored with `git checkout`):
  - (a) the rate-limit warning removed: `RateLimitsWrites` and `SetSyslogRaceSafe` red;
  - (b) the at-capacity warning logged at Error: `BoundedConcurrency` red on the level check;
  - (c) at-capacity drops not logged: `BoundedConcurrency` red on the sum.
- **golangci-lint** `--allow-parallel-runners ./internal/secure/...`: 0 issues.
