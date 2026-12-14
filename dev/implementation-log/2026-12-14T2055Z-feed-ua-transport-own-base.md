# 2026-12-14 20:55Z — UserAgentTransport tests forward through their server's transport

**Plan:** `dev/plans/2026-12-14-feed-ua-transport-own-base-plan.md` (cause, probe design, discoveries).

**What was built.**
- `TestUserAgentTransport_SetsUA` and `TestUserAgentTransport_DoesNotOverride` (`internal/feed/util_test.go`) give their `UserAgentTransport` the base `srv.Client().Transport` instead of `http.DefaultTransport`. Nothing else changes: both stay parallel and keep their names and assertions.

**Why.**
- Both tests get bodyless responses. For such a response Go 1.27.5 pools the connection before `RoundTrip` returns, and any parallel test's `httptest.Server.Close` closes the idle connections of `http.DefaultTransport`. A close in that gap can fail the request with "http: CloseIdleConnections called". The cause was found in PR #470 for `testutil/reroute`.

**Evidence.**
- A temporary probe, not committed, closed the default pool from an `httptrace` `PutIdleConn` hook on every request, over 500 requests in each test's shape. With `http.DefaultTransport`, 75 and 80 of 500 failed. With `srv.Client().Transport`, 0 of 500 failed in both shapes, and 0 of 500 in six more runs under `-race -count 3`.
- `internal/feed` case set: 85 cases before and after, diff-cases SAME.
- Breaks in `UserAgentTransport.RoundTrip` (a wrong agent; always overriding) turned exactly the matching test red. Both were restored with `git checkout --`.
- `-race -count 3` on both tests passed, and `golangci-lint` was clean.

**Gotchas.**
- The other feed tests that use `http.DefaultTransport` (the `epss`, `ghsa`, `kev` and `osv` golden tests) are outside the gap. Their responses have bodies, and such a connection is pooled only after the caller reads the body, after `RoundTrip` has returned.
- `UserAgentTransport.RoundTrip` sets the header on the caller's request, which the `RoundTripper` contract asks implementations not to do. That is production code, so it is recorded in the plan and not changed here.
