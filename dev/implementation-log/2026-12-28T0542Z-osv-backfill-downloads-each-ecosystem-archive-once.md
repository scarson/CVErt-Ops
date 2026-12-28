# OSV Backfill Downloads Each Ecosystem Archive Once

- A first OSV import read the bucket's `all.zip` (3.5 GB on 2026-12-28) and downloaded it again in every 10-minute job: about 390 GB on the ingest of November 2026, and 0.6 to 1.8 TB for the records of today. It reads `<ecosystem>/all.zip` for each name in `ecosystems.txt` instead, in name order, and the adapter keeps the archive it is reading from one job to the next. A whole import downloads 2.1 GB.
- The cursor's `after` is `<ecosystem>/<id>` for both kinds of run, and `<ecosystem>/` when an ecosystem is to be started. A backfill position without an ecosystem, as a backfill of `all.zip` stored it, is an error: read as an ecosystem name it would pass over the ones that sort before it. `UPDATE feed_sync_state SET cursor_json = NULL WHERE feed_name = 'osv';` starts such a backfill again.
- Chainguard, MinimOS and Wolfi are not imported, by a backfill or by an incremental run (`ecosystem.Imported`). They have 2.2 million of the bucket's 3.2 million records. Over 90% of a sample of 4,000 each from Wolfi and MinimOS name their CVE only in `upstream`, which the adapter does not read, so each would be an entry of its own; and the check endpoint takes no `pkg:apk/wolfi` package URL. Support for these images needs both first.
- `ecosystem.Valid` refuses the three names, so version checks, alert rules, watchlists and `GET /cves?ecosystem=` do too. The reason is alert rules and watchlists: one with such a name would be stored and never match, with no sign of it. `/check` needs no refusal to be safe without data, since it answers `cannot_evaluate` (`distro_package_not_found`) when it finds no row; only rows left from an earlier import could give `not_affected`. The refusals say that the data is not imported (`ecosystem.Refusal`). Rows of these ecosystems in a database that has them stay, and nothing updates them.

## Decisions

- **Archives per ecosystem, not one kept `all.zip`.** The index of `all.zip` alone takes about 690 MB of memory, against a container limit of 1 GB, and the file 3.5 GB of disk. The largest archive of one ecosystem, Ubuntu's, is 1 GB.
- **A page also ends at 64 MB of JSON.** Pages of 1,000 advisories held up to 474 MB of it in the Ubuntu archive, 534 MB with what was parsed from it, inside a container limit of 1 GB.
- **The factory keeps the OSV adapter, not a cache of files.** `ingest.BuiltInAdapters` returns a factory that gives every OSV job one adapter. The `feed_ingest` queue runs one job at a time, so the adapter needs no lock. It has no `Close`, because the handler closes an adapter at the end of each job.
- **A kept archive belongs to one backfill's snapshot.** A change made between two backfills is before the later one's snapshot, so an older archive would leave it out and no incremental run would fetch it.
- **A list in the code, not a setting.** Changing it on a running instance needs a new backfill and changes what the API accepts.

## Checked against the live bucket on 2026-12-28

- No archive was older than the newest line of its ecosystem in `modified_id.csv`. The archives of Go, PyPI and Wolfi held exactly the advisories the list names, none older than its line.
- A walk of the whole bucket with the real adapter, without merging, read 993,787 advisories, none unreadable and none twice, from 46 downloads of 2,098,334,564 bytes together. The count equals that of the lines of imported ecosystems in `modified_id.csv` (saved a few minutes earlier).
- A walk of the Ubuntu archive with the 64 MB page limit read its 82,758 advisories with a peak resident size of about 230 MB; the walk without the limit had reached 1.06 GB.
- Not measured: an import with merging into a database.

## Known limits

- A server that restarts during an import downloads the current ecosystem's archive again. With two processes, each can download an archive.
- A backfill that is paused, or that waits for its next job, keeps up to 1 GB of disk. On Windows, which cannot remove an open file, stopping the server then leaves the file in the directory for temporary files.
- An advisory filed under several imported ecosystems is read once for each: 49,690 of 993,787 reads. Its second merge changes nothing.

## Quality

- The tests failed before the change, and seven deliberate defects in the paging, the skipping, the page limit and the kept archive each failed at least one test.
- The full Go suite passes, and `golangci-lint run ./...` reports 0 issues. The web unit tests of the rule editor and CVE pages and the type check pass with the regenerated vocabulary.
