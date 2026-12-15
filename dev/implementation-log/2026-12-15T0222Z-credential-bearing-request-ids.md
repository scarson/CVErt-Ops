# Credential-bearing request IDs

> **Date:** 2026-12-15
> **Commits:** `cd1ef8c7`..(this entry) on `fix/request-id-credentials`, pull request 514
> **Plan:** `docs/handoffs/2026-12-14-agent-access/request-id-credential-brief.md`; the request-ID row of `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` section 9

## What was built

| Feature | Files | Description |
|---|---|---|
| Request ID filter | `internal/api/request_id.go`, `internal/api/server.go` | `discardCredentialRequestID`, registered immediately before chi's `RequestID`, deletes a supplied `X-Request-Id` whose first value holds a credential (chi then generates one) and deletes every later value. Never refuses, never logs the value. |
| Detector | `internal/api/request_id.go` | `requestIDHoldsCredential`: issued shapes (API key, SCIM token, JWT with the server's encoded HS256 header) by one RE2 regexp; presented values (bearer, seven credential cookies, DBSC proof, callback `code`/`state` on the four callback paths, invitation path token) by substring, at most 16 distinct values. |
| Response echo | `internal/api/request_id.go` | `echoRequestID`, the inline echo of `server.go` moved to a named middleware, unchanged, so tests build the same chain. |
| Tests | `internal/api/request_id_test.go` | `TestRequestIDCredentialDetection`, `TestRequestIDCorrelation`, `TestMCPRequestIDCorrelation`, all database-free. |
| Docs | `dev/implementation-pitfalls.md`, `docs/agents.md` | AUTH-38; the agent guide says to quote the returned ID. |

## Key implementation decisions

- **Issued JWT matched by its encoded header** — `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9` followed by two base64url segments, so matching stays linear and no candidate substring is decoded. The detection test issues each of the four JWT forms, which pins the header against the jwt library.
- **Every value of `code`, `state` and `Secure-Session-Response` is presented**, not only the first that the handlers read; they count toward the 16-value bound.
- **Invitation rule by path shape only**, regardless of method.
- **Unparseable cookies** are checked by splitting the Cookie lines as `net/http` does and comparing names only, never values.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/api/...:** 0 issues.
- **Tests:** red run of the three new tests failed for the expected reasons; green run of the three plus `TestMiddleware_RequestID`, `TestMiddleware_RequestID_404`, `TestServerErrorProblem_PlainHandlerErrorIsLoggedNotSent`, `TestCORS_ActualRequestWithCredentials`: all pass. No database test was run; the full suite runs in CI.
- **openapi.json, go.mod:** unchanged.
