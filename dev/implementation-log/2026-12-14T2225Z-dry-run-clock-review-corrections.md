# Dry-run clock review corrections

## What was built

| Item | Description |
|---|---|
| `internal/api/dry_run_failure_test.go` | Comment only. The readings' difference includes the whole statement timeout provided the database clock does not step backwards (Astra turn 36). |

## Key decisions

- **Astra's answer to the orchestrator's question.** No request, transaction or connection-pool ordering can make the database-clock difference shorter than the statement timeout:
  - both readings and PostgreSQL's timeout deadline use the same `gettimeofday` wall clock;
  - `statement_timeout` applies to the candidate statement, including its preparation, which falls inside the measured request;
  - the clock query references no table.

  The one residual risk is a backward step of the database wall clock, after the first reading and before PostgreSQL sets its deadline, or after it fires and before the second reading. That risk is environmental, and gets no tolerance. The bound stays exactly 10 s.
- **Corrections to `2026-12-14T2221Z-dry-run-time-limit-measured-on-the-database-clock.md`,** which is left as committed:
  - "the readings' difference can only be longer than the statement's wait, never shorter" holds provided the database clock does not step backwards;
  - "a pool connection other than the one holding the lock" is right, but `f.db.DB()` shares the server's pgxpool; it is not a separate pool;
  - the break failed at 9.517419 s (unsaved) and 9.518593 s (saved); the entry gave the first for both routes;
  - the roughly 1.6 % is the difference observed over the paired measurement, not an established persistent clock-rate error.

## Quality checks

- `api-dryclock-after-2` (the file's tests and the control): `STATUS: PASS`, 10 cases.
- `go vet ./internal/api/`: exit 0. `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
