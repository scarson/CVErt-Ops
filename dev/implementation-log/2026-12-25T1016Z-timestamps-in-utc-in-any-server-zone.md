# API timestamps are in UTC in any server time zone

PLAN.md §16 says that all timestamps are UTC ISO 8601. They were only on a
server whose own time zone is UTC. The campaign's final full run found it: four
report tests failed on a Windows host in UTC-6, with
"next_run_at = 2026-12-25T03:59:01-06:00, want it unchanged
(2026-12-25T09:59:01Z)", and passed on CI, whose zone is UTC.

## Cause

pgx returns a `timestamptz` in the process's time zone (its binary decoder uses
`time.Unix`, which gives `time.Local`). About 60 `Format` calls in
`internal/api` and about 25 response fields of type `time.Time` then answered
with that zone's offset. Only some handlers converted to UTC. The SCIM group handlers write the letter Z
themselves, so there the answer named the wrong instant: with the process at
UTC+9, a group created at 10:14:01Z had `meta.created` 19:14:01Z.

## Change

`store.ScanTimestampsInUTC` (`internal/store/store.go`) registers a timestamptz
codec whose scan location is UTC on every connection of a pool. `newPool`
(`cmd/cvert-ops/main.go`) and testutil's `openPool` both call it, so tests and a
deployment cannot differ. The `database/sql` handle that sqlc's code uses is
built on the same pool and reads the same type map, so it is covered.

Converting at each site was the alternative: about 85 edits, and the next
handler can forget one. No existing `.UTC()` call was removed.

Not covered: a timestamptz inside an array or a range. pgx picks the codec for
those by the destination type, and no test covers them. Production code reads
none. The migration connection is not a pool and reads no timestamp.

On a server in UTC the API's answers do not change. The Go value does: its
location is `time.UTC` and no longer `time.Local`.

## What depends on the zone of a scanned time

Every use of `time.Local`, `.Local()`, `.Location()`, `.In(`, `LoadLocation`,
`Format`, calendar parts, `Truncate`, `AddDate` and time equality in production
code was read.

Changes on a server whose zone is not UTC:

- API timestamps, as above, and the invitation email's expiry date
  (`internal/api/orgs.go`), which is now the UTC date.
- Scanned times in log records are written in UTC.

Unaffected:

- Digest schedules (`internal/notify/digest_schedule.go`) convert to the
  report's own zone with `t.In(loc)`.
- `internal/alert/lookback.go`, `internal/feed/epss`, `internal/check/feeds.go`,
  `internal/doctor`, `internal/merge/match_inputs.go` and the page cursors with
  `.UTC()` convert to UTC before they format or take a calendar day.
- `retryAfterMidnight`, the audit log's default window, MFA trust periods,
  retention cut-offs (also the one compared as a date) and report runs start
  from `time.Now()`, not from a scanned time.
- Feed cursors and dates (NVD, GHSA, CSAF, KEV) are parsed from the feed or from
  the cursor's JSON.
- The versions a digest sent are written as JSON and compared by Postgres as
  `timestamptz`, by instant. Cursors carry an offset and are parsed again.
- No production code compares times with `==` or uses one as a map key.

## Tests

- `TestPoolReturnsTimestampsInUTC` (store) and `TestNewPool_ReturnsTimestampsInUTC`
  (cmd/cvert-ops) require the location `time.UTC` itself. They fail without the
  setting on a UTC host too, where the location is `time.Local`.
- `TestTimestampsAreInUTC` and `TestSCIMGroupTimestampsAreInUTC` (api) read a
  time through HTTP and compare it with the text Postgres gives for it.
- `TestMain` of `internal/api` sets the process's zone to UTC+9, so the whole
  package runs in a zone that is not UTC, on CI as well. It is set there and not
  in a test because `time.Now` reads `time.Local`, and a write while other
  goroutines run is a data race.

Logs: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-25/runs/api/`
(`utc-*`). Red before the setting, green after. With the call removed from
`newPool`, `TestNewPool_ReturnsTimestampsInUTC` fails. With the function set to
the local zone the store and API tests fail.
