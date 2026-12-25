# Feed records that cannot be stored

## What was built

- `merge.RefusedError` (`internal/merge/refused.go`): the merge marks a record that cannot be stored because of its own data. The PostgreSQL errors that a feed's value can cause count (22001, 22003, 22007, 22008, 22021, 22P02, 22P05, 54000, 54001), and so do the merge's own errors about one record: an ID over its bound, a value with no JSON form.
- The feed handler leaves such a record out with a warning and goes on (`internal/ingest/left_out.go`). The run fails above 10 refused records (`feed.MaxLeftOutRecords`), or when it refused at least two and more than it stored. The cursor then returns to the page of the first refused record, or to the start of a run that the second rule failed. `GetLastFeedSuccessCursor` tells a run that stands for itself from one that continues an unfinished one, which the second rule does not hold for.
- The number left out is in `feed_fetch_log.error_summary`, in the metric `cvertops_feed_records_left_out_total{feed, reason}`, and behind the alert rule `FeedRecordsLeftOut`.
- Custom JSON feeds log and count records with a malformed CVE ID.
- EPSS applies the limit to the rows it leaves out and returns their number (`epss.Result`). Malformed IDs fail the run only after all other scores are applied.
- The search index rebuild repeats a refused batch one CVE at a time, leaves out the refused CVEs, and fails above the same limit.
- The ingest endpoint answers "the patch holds data that cannot be stored" for a refused patch. Each of its patches was already independent of the others.

## Decisions and gotchas

- No migration. `error_summary` is already in the feeds API and on the admin feeds page, so a run uses it for the count. A failed run has the count after its reason.
- The limit is a number and not a share. A share of a first import of hundreds of thousands of records is thousands of records. It holds for one job, so a first import over many jobs can leave out up to 10 in each. The metric and the alert show that.
- One refused record never fails a run. A Red Hat run can consist of one bad record and 404s, and an incremental feed's only change can be the bad record. Either would stop its feed under a rule about shares alone.
- The codes are listed one by one. No constraint on the tables a merge writes judges a value that a feed sends, so 23502 and 23514 mean that the schema does not match the code, as do 22P03, 22012, 22023, 54011 and 54023. Counted as refusals, they would cost a feed with one record a run every record, with each run a success. An unforeseen code stops the feed at the record, which loses nothing.
- PostgreSQL also reports 54000 when it has no transaction or multixact IDs left. Only the source file in the error tells this from a value over a limit.
- A small run that fails returns to its start and not to the page of the refused record. A run from that page would count as one that continues, and would pass over the records.
- Without the exception for continued runs, one failed fetch before a last page with two bad records and one good one stops the feed for good: each later run reads only that page.
- The text of a class 22 error can quote the value (`invalid input syntax for type integer: "..."`), so `RefusedError` gives the step and the SQLSTATE alone for that class.
- `increase()` does not see the step from no series to a first value, so the scheduler creates each feed's counters at zero.
- Malformed CVE IDs of a custom feed do not count towards the limit: such a feed can list other advisories in the same field.
- The counter grows by the records on completed pages, in a failed run too: its cursor stays past them, so no later run reports them. Those on the page that ended the run are read again.

## Quality checks

- Tests run against PostgreSQL 18 with its own errors where a record can cause them (22021, 22P02, 54000, 54001, 57014, 55P03, 57P01, 25006, 42P01, 42703, 23502, 23505, 23514), and with a trigger that raises the code for the others. They check that a refused record leaves no row, no advisory lock and no open transaction.
- `internal/merge`, `internal/ingest`, `internal/feed/...` and `internal/metrics` pass in full. The ingest endpoint and the rebuild job's tests pass by name.
- The limit is tested with the real generic, MITRE, OSV and GHSA adapters: the runs before the repair fail, and the one after it merges every record.
- `promtool test rules` with a rule test of its own: the alert fires from the first record left out for a day, does not fire at a restart or for malformed IDs, and sees a count that grows between a restart and the next scrape, and in one of several processes. It misses a record that a process counted before Prometheus ever scraped that process under its address. The log and the fetch log still show it.
- 54 deliberate breaks, each caught by a test. Four were first missed and led to tests: the refusal's text quoting the record, a rebuild that meets a full disk while it repeats a refused batch, a last success that the fetch log no longer holds, and an EPSS file with many unusable scores.
- `go vet`, `go build` and `golangci-lint` report nothing. The pitfall check found nothing.
