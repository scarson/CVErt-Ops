# Migrate command test asserts its log

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-cmd-logs`
> **Context:** test-suite audit, alert-notify area, finding AN-43 in `dev/test-suite-audits/2026-12-14/inventory-cmd-cvert-ops.md` ("capture where the code takes a logger; otherwise report only").

## What was built

`TestRunMigrate_RunsWithoutEncryptionKey` (`cmd/cvert-ops/auto_migrate_test.go`) captures the default logger with `testutil.CaptureDefaultLog`. It is serial already, because it calls `t.Setenv`. It asserts what the migrate command logs:
- one INFO "running migrations";
- one INFO "migrations complete" with a schema version;
- no other record.

No production change.

## What is not captured, and why

On dev at `7314228e`, the two files print 3 log lines, not the 18 the inventory counted. No rotate test logs: `rotate.go:144` logs only after a successful rotation run through the command, which no test does. After this change one line is left:
- `INFO migrations complete version=70`, from `TestAutoMigrate_ReturnsAndReleasesItsLock`, through `autoMigrate` and `migrateUp` (`cmd/cvert-ops/main.go:729`).
  - `migrateUp` logs through the `slog` package functions and takes no logger.
  - The test is parallel, and `CaptureDefaultLog` refuses a parallel test.
  - Capturing it needs either a logger passed to `migrateUp`, which is a production change, or making that test serial. Neither is done here.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`.

- **Tests:** the 15 tests of the two files PASS before, 22 cases (`20261214T103725Z-cmdlogs-before.jsonl`), and after (`...103827Z-cmdlogs-after.jsonl`). `diff-cases`: SAME.
- **Log lines** in the run's output: 3 before, 1 after (the one above).
- **Break:** the "running migrations" log call removed from `runMigrate` turned the test red on the start record and on the record count (`cmdlogs-break-start`). Restored with `git checkout`.
- **golangci-lint** `--allow-parallel-runners ./cmd/cvert-ops/...`: 0 issues.
