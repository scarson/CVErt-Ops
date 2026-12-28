# Test-suite audit: the 5xx ERROR record keeps its request ID after PR 514

Written after the run below, which ended at 02:40:00 UTC on 2026-12-15, by the
campaign orchestrator.

## What was checked

Pull request 514 (a middleware, `discardCredentialRequestID`, before chi's
`RequestID` in `internal/api/server.go`) merged to dev at 02:38:59 UTC as
`161aa8de`. Pull request 516 (CLI rules commands) merged at 02:37:06 UTC as
`fa7682cd`. The campaign owed one check when 514 merged: that the ERROR record
written by `serverProblemWithoutErrorText` (pull request 482, which leaves the
error text out of a 5xx response and logs it) still carries the request ID.

The six `TestServerErrorProblem_*` tests in
`internal/api/server_error_problem_test.go` send a request with an
`X-Request-Id` header and read the log records by that `request_id`, so they
fail if the record loses the ID.

## Result

Targeted run on dev `161aa8de`, 02:39:49 to 02:40:00 UTC, twelve tests by
exact name in `internal/api`: the six `TestServerErrorProblem_*` tests,
`TestNullByteRefusal_CVERoutes`, and the five tests of pull request 514
(`TestRequestIDCredentialDetection`, `TestRequestIDCookieLimit`,
`TestHoldsSubstring`, `TestRequestIDCorrelation`,
`TestMCPRequestIDCorrelation`). 25 cases, 25 pass, 0 fail, 0 skip.

Log: `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\wave-5\20261215T023949Z-after-514-request-id.jsonl`

A first attempt at 02:39:34 UTC ran no test, because the runner takes exact
names and was given a regular expression. It is not a result.

## Still owed

The whole-package checks of `internal/api` and `cmd/cvert` on dev (wave 6),
after the held units merge. This run was targeted and does not replace them.

Full suite: not run since `36c52358`.
