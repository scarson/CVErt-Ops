# First imports keep what they read

## What was built

- `feed.Do` (`internal/feed/busy.go`): every request of every adapter goes through it. It waits and sends the request again on 429, 502, 503 and 504, and on a 403 with a rate-limit header. It follows `Retry-After` and GitHub's `X-RateLimit-Reset`. `feed.BusyError` carries a longer wait to the feed's backoff.
- `FetchResult.Interrupted`: a page that ends at the last record read before a failed request. The handler stores it with its cursor and then fails the run. MSRC, Red Hat (walk and changes), OSV changes and CSAF indexes use it. Their pages also end after 90 seconds.
- `FetchResult.PassedEmpty`: a page without records that moved past a part of the source known to end. NVD returns each window without records as such a page.
- A run that stored a page before it failed counts as the first failure, so the next run starts after 1 minute and not after up to 8.5 hours.
- Feed jobs have one attempt in the job queue. The scheduler and the backoff decide when a feed runs again.

## Retry-After by adapter

No adapter honoured `Retry-After` or repeated a request before this change. All do through `feed.Do`. The pace is that of each adapter's limiter.

| Adapter | Pace | What one failed request cost |
|---|---|---|
| NVD | 1 in 6 s; 1 in 0.6 s with a key | every window without records passed in the run |
| MSRC | 1 a second | up to 100 documents |
| Red Hat | 2 a second | a list page, or 100 changed CVEs |
| OSV | archive 1 in 5 s, change list 1 a second, records 20 a second | a page of changed advisories |
| CSAF index feeds | configured, 1 a second by default | the documents of the page |
| GHSA | 1 a second | nothing that was read: one request is one page |
| Custom JSON feeds | configured, 1 a second by default | nothing that was read |
| MITRE, KEV, EPSS | one file for each run | the download |

NVD documents 5 requests in a rolling 30 seconds without a key and 50 with one, and the limiter keeps to that. It lives for one job, and `lock_key` allows one job for each feed in all processes, so a restart or a second process does not raise the rate.

## Measurements of 2026-12-25

- NVD's first 66 windows (2002 to September 2023) have no records. The last three hold most of about 454,000.
- An NVD walk from an empty database without a key, 27 minutes in four runs, after 2 minutes and a restart: 17 windows passed before the restart were kept, 44,227 records were stored, and no request met a 429. One 502 was waited out.
- An MSRC walk of 1,404 documents over 26 minutes, with a kill in the middle: about 440 documents a run. Two documents were refused with 502, one of them twice, and the walk went on. No 429 was met, in the walk or in 600 more requests at one a second.
- After a kill the feed's job is recovered 12 minutes after it started, and the next one continues from the saved cursor.

Estimated time of a complete first import of one feed:

| | Before | After |
|---|---|---|
| NVD without a key, no refusals | about 4 hours, if the 66 windows fit one 10-minute job | about 4 hours |
| NVD without a key, 429 after 10 to 18 requests | does not end: 66 windows in one run are needed | about 4 hours and some minutes |
| NVD with a key | about 4 hours | about 4 hours |
| MSRC, no refusals | about 3.5 hours | about 3.5 hours |
| MSRC, 429 after about 200 requests | 20 to 40 days: one or two pages a run, and up to 8.5 hours between runs | 5 to 9 hours |

The times with refusals are calculated from the measured pace and the backoff. Storing records, not the request limit, sets NVD's pace, so a key changes little.

## Decisions and gotchas

- `Incomplete` did not fit a refused request: it keeps the cursor in front of the page, because records in it could not be read.
- The handler's rule that an empty page ends a run stays. `PassedEmpty` goes past it only while the cursor moves.
- OSV returns the error, not an interrupted page, while its pass has no record. The pass tells a renamed bucket from a few missing advisories by that.
- A refusal is waited out for 2 minutes at most for one request and never in the last minute of the job, so the page in hand can be stored.
- The Red Hat cursor holds how much of a list page was read. The list is newest first, so entries added meanwhile move the rest back and are read twice, not missed.

## Quality checks

- 42 deliberate breaks of the retry, the handler, the scheduler and the adapters, each caught by a test. One was first missed: a 403 with the rate headers while requests remain.
- Tests with fake servers cover 429 with and without `Retry-After`, 502 in the middle of a page, a walk whose every run is refused, a restart, and the job's time limit. Waits run on `testing/synctest`'s clock.
- `internal/ingest` and `internal/feed/...` pass in full with `-race`. Golden tests are unchanged. `go vet`, `go build` and `golangci-lint` report nothing.
- The EPSS test of a slow apply runs on `testing/synctest`'s clock: its timeout of 300 ms ran out on a loaded CI runner before the test server answered.
- GHSA was not tried live.
