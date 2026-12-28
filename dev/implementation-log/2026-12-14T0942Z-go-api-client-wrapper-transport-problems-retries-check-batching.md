# Go API client wrapper: transport, problems, retries and check batching

> **Date:** 2026-12-14
> **Commits:** `8d7d680b`..`17696596` on `feat/api-client-wrapper` (branched from `feat/generated-api-client` at `1a852cda`; `origin/dev` merged at `12453bed`)
> **Plan:** `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 2: client wrapper"; rules in `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, sections 4 and 9

## What was built

| Feature | Files | Description |
|---|---|---|
| Construction | `internal/apiclient/client.go` | `New` (URL rules, key format, private CA file) and `NewInProcess` (given `RoundTripper`, fixed `.invalid` origin, nil refused). The client owns its `http.Client`: no redirects followed, no cookie jar. The key is redacted in every formatting and JSON of `Config` and `Client`. |
| One request | `request.go`, `operation.go` | Calls the generated methods that return `*http.Response` through a per-attempt Doer; bounded read at the operation's limit plus one byte (`MaxCheckResponseBytes`, `MaxResponseBytes`); judged by size, then redirect, then status; raw bytes kept on `Result` and on errors. |
| Problems | `problem.go` | `*Problem` from status, headers and raw body by content type; `Retry-After` with `HasRetryAfter`; ten predicates that need status and type together; type strings copied from `internal/api`. |
| Client errors | `errors.go` | `TransportError`, `BodyTooLargeError`, `RedirectError`, `DecodeError`, `InputError`, `AttemptRefusedError`. |
| Policy and execution | `execution.go` | `Policy` value (`MCPPolicy`, `CLIPolicy`), `Execution` with a shared wait budget, the `BeforeAttempt` hook, an injectable `Clock` and jitter. |
| Retries | `request.go` | Rate-limit and busy waits within budget and deadline, attempt bound, one connection retry for transient failures of replayable operations. |
| Operation methods | `operations.go` | Seventeen thin methods; replace lists refuse nil; rule bodies carry conditions byte for byte; whoami validation with unknown enum values reported as `Unsupported`. |
| Check batching | `check.go` | Batches by count and encoded size, candidate-limit and time-limit splits, the stop rule with per-item causes, response validation, and the merged `CheckRun`. |

## Key implementation decisions

- **Plain http to `localhost` is allowed** as well as to loopback IP literals, so the documented `http://localhost:8080` works. Any other name is refused.
- **The key check accepts lower-case hex only**: `internal/auth.GenerateAPIKey` writes `hex.EncodeToString`, so an upper-case key could never authenticate.
- **`Retry-After` is read as whole seconds only.** The server sends seconds; an HTTP date counts as not valid. A rate limit without a valid header is returned at once; a busy slot without one waits 1 second.
- **Every body is encoded once and replayed from bytes**, so "the body can be replayed" always holds; replay is decided by the operation (create item and delete are never resent).
- **"Sent" means the request reached the transport** (the hook allowed it and the generated client called its Doer). A request that then failed to connect counts as sent, since the server may have received it.
- **A time-limit 503 that may not be split** (MCP's policy, an exhausted branch allowance, or a single item) leaves its items unanswered and the run continues; it is not a stop.
- **Differing echoed EPSS thresholds are a `DecodeError` on the later batch**, which stops the run; the earlier batches stay answered.
- **`CheckRun.Unanswered[].Cause` is `json:"-"`**: rendering a cause is the CLI's and the MCP layer's job.
- **Whoami validation** requires the principal, user and server for any principal, and for an API key the key's ID, role and scope, and the org's ID, role, suspension and rate limit. Unknown principal, role, scope and rate-limit scope values are kept and listed in `Result.Unsupported`. The check run lists unknown result status and priority and advisory verdict and priority.

## Gotchas discovered

- **`bodyclose` flags test factory functions** whose type is spelled `func(*http.Request) (*http.Response, error)`. A named `responder` type for the same signature clears it without a suppression.
- **The generated client sends query parameters in declaration order**, not sorted.
- **A client-side GET has a nil `Body`**; a handler run in memory from a test `RoundTripper` needs `http.NoBody` put in its place.

## Quality checks

- **golangci-lint run --allow-parallel-runners ./internal/apiclient/...:** 0 issues, with inline gosec suppressions with reasons (G704 on the client's own send; G101, G124 and G705 in tests).
- **Import boundary:** `go test -count=1 -run '^TestAPIClientLinksNoServerPackage$' ./internal/apiclient/gen/` passes; the package links only the standard library, the generated client and its runtime.
- **Tests:** named runs per behaviour while working, then one `go test -count=1 ./internal/apiclient/` after merging `origin/dev`: 100 tests pass. All are database-free; none starts a container, sleeps or opens a connection other than `httptest` on loopback. The full suite was not run.
