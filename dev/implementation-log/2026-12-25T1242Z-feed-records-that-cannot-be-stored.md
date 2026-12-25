# Feed records that cannot be stored

## What was built

- `merge.RefusedError` (`internal/merge/refused.go`): the merge marks a record that cannot be stored because of its own data. PostgreSQL's data exceptions (class 22), exceeded limits (class 54) and not-null and check constraints (23502, 23514) count, and so do the merge's own errors about one record: an ID over its bound, a value with no JSON form.
- The feed handler leaves such a record out with a warning and goes on (`internal/ingest/left_out.go`). The run fails above 10 refused records (`feed.MaxLeftOutRecords`), or when it refused at least two and more than it stored. The cursor then returns to the page of the first refused record.
- The number left out is in `feed_fetch_log.error_summary` of a completed run, in the metric `cvertops_feed_records_left_out_total{feed, reason}`, and behind the alert rule `FeedRecordsLeftOut`.
- Custom JSON feeds log and count records with a malformed CVE ID.
- EPSS applies the limit to the rows it leaves out and returns their number (`epss.Result`).
- The search index rebuild repeats a refused batch one CVE at a time, leaves out the refused CVEs, and fails above the same limit.
- The ingest endpoint answers "the patch holds data that cannot be stored" for a refused patch. Each of its patches was already independent of the others.

## Decisions and gotchas

- No migration. `error_summary` is already in the feeds API and on the admin feeds page, so a completed run uses it for the count.
- The limit is a number and not a share. A share of a first import of hundreds of thousands of records is thousands of records. It holds for one job, so a first import over many jobs can leave out up to 10 in each. The metric and the alert show that.
- One refused record never fails a run. A Red Hat run can consist of one bad record and 404s, and an incremental feed's only change can be the bad record. Either would stop its feed under a rule about shares alone.
- 23503 and 23505 are not refusals: they depend on other rows, so a retry can succeed.
- PostgreSQL also reports 54000 when it stops assigning transaction IDs to prevent wraparound. The sync state cannot be written then either, so the cursor does not move.
- The text of a class 22 error can quote the value (`invalid input syntax for type integer: "..."`), so `RefusedError` gives the step and the SQLSTATE alone for that class.
- `increase()` does not see the step from no series to a first value, so the scheduler creates each feed's counters at zero.
- Malformed CVE IDs of a custom feed do not count towards the limit: such a feed can list other advisories in the same field.
- The counter grows only in runs that complete. A failed run's records are read again.

## Quality checks

- Tests run against PostgreSQL 18 with its own errors where a record can cause them (22021, 22P02, 23514, 54000, 57014, 55P03, 57P01, 25006, 42P01, 42703, 23505), and with a trigger that raises the code for the others. They check that a refused record leaves no row, no advisory lock and no open transaction.
- `internal/merge`, `internal/ingest`, `internal/feed/...` and `internal/metrics` pass in full. The ingest endpoint and the rebuild job's tests pass by name.
- 31 deliberate breaks, each caught by a test. Two were first missed and led to tests: the refusal's text quoting the record, and a rebuild that meets a full disk while it repeats a refused batch.
- `go vet`, `go build` and `golangci-lint` report nothing. The pitfall check found nothing.
