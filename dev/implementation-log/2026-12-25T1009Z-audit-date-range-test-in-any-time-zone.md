# The audit log's date range test works in any time zone

`TestAuditAPI_Filters/DateRange` (`internal/api/audit_log_test.go`) failed when
the process's time zone was ahead of UTC: "date range (all recent): got 0,
want 4".

## Cause

The test put local RFC 3339 times into the query string unescaped. A zone ahead
of UTC writes its offset with a plus sign, `+09:00`, and a plus sign in a query
string is a space. The handler answered 400, as it should. The test did not read
the status, so it reported an empty list. Its second half expects an empty list
and passed on that 400.

UTC and zones behind UTC write no plus sign, so neither CI nor the Windows host
(UTC-6) showed it. It was found by running the package once with the process
zone set to Asia/Tokyo. Go does not read `TZ` on Windows, so the zone was set
with `time.Local` in an uncommitted test file.

## Change

The test encodes the query and requires 200 for both requests.

## Checks

Logs: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-25/runs/api/`
(`audit-range-*`; the package runs are `api-zone-utc` and `api-zone-tokyo`).

- Six cases before and after, same names. After: they pass on this host and with
  the zone set to Asia/Tokyo.
- Break 1, the handler answers 400 to a request that has `before` and no
  `after`: the changed test fails with "status 400, want 200". The earlier
  version of the test passes.
- Break 2, the handler moves `before` a year later: "got 4, want 0".
- `golangci-lint` on `internal/api`: 0 issues.
