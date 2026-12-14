# The lockout fail-open test captures and asserts its error log

## What was built

| Item | Description |
|---|---|
| `TestDBLockout_FailOpenOnDBError` (`internal/api/lockout_test.go`) | Captures the default logger as JSON, gives its context a unique `request_id`, and after its existing assertions requires exactly one record for that `request_id`, at `ERROR`, with message `lockout: get state` (`lockout.go:54`). Before, that record went to the test output unchecked, against the rule that test output is pristine. It no longer calls `t.Parallel()`, because `CaptureDefaultLog` forbids it; its doc comment says so. |

Assigned by the orchestrator (2026-12-14) as its own commit, after the API-U11 PR review found the record.

## Quality checks

- **Run** (`api-adopt-p1b`, the nine `TestDBLockout_*` tests): `STATUS: PASS`, `CASES: 9 (pass 9, fail 0, skip 0)`. The log holds no uncaptured `lockout: get state` line (0, against one per run before, as in `api-u11-before.jsonl:78`).
- **Break** (`api-adopt-break-failopen-log`): the `slog.ErrorContext` call at `lockout.go:54` removed → `lockout_test.go:295: log records = [], want exactly one ERROR "lockout: get state"`. Restored with `git checkout`.
- `go vet ./internal/api/`: clean.
