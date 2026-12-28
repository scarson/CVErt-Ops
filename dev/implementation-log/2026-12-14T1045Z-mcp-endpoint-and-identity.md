# MCP endpoint and identity

## What was built

- `POST /api/v1/mcp` in `cvert-ops serve`, registered only when `MCP_ENABLED` is true (default false). `internal/api/mcp.go` holds the Origin and cookie guard (ahead of `csrfProtect`), bearer-only authentication through `tryAPIKeyAuth` with `WWW-Authenticate: Bearer` on its 401, strict identity over `lookupAPIKeyIdentity`, rate accounting by message class, and dispatch to the MCP Go SDK v1.9.1 (stateless, JSON responses, a server built per request).
- Two problem types: `urn:cvert:error:mcp_identity_unavailable` (403) and `urn:cvert:error:mcp_identity_lookup_failed` (500). Neither is in `openapi.json` or `docs/agents.md`: the route is not in the OpenAPI document.
- `internal/api/mcp_transport.go`: the in-process `http.RoundTripper` for the endpoint's API client. Allow-list `GET /api/v1/whoami` only; a new inner request with a clean context and two cancellation links; a response writer capped at the operation's limit plus one byte.
- `internal/mcpserver`: the tool catalog with the role-and-scope eligibility rule, the result renderer (one marshal, 48,000-character budget), the bounded error result (4,000 characters) with a stable `kind` per wrapper error, the per-call execution (50 seconds, cancelled with the outer request) and log line, and the `whoami` tool.
- Route on the watch allow-list, in the scope inventory, and excepted by full match from the route-parity test and the watch-scope publication check. `MCP_ENABLED` documented in `.env.example` and passed in `docker/compose.prod.yml`.

## Key implementation decisions

- The key creation rule for role and scope is one function, `apiKeyRoleScopeError` (`internal/api/apikeys.go`), used by key creation and by the endpoint's strict identity check; `parseRoleStrict` sits beside `parseRole`, which is unchanged.
- The endpoint's constructor takes the identity lookup and the transport's dispatch handler as parameters, so `TestMCPHTTP` injects a failing lookup, a lookup that suspends the org, and a gate in front of the router, through endpoint instances of the same server.
- Error results cut `title` and, past 256 characters, `type` (each with a `..._truncated` flag), beyond the fields the plan names, so that the 4,000-character bound holds for any problem body. No type the server declares comes near 256 characters.
- The refusal of `subscriptions/listen` under an older revision, and of a listen notification, is a plain-text 400 like the SDK's own answer to an unknown method; the other outer refusals are problem bodies.

## Gotchas discovered

- `docker/compose_test.go` (`TestProductionAppReceivesEverySetting`) fails for any new `config.Config` setting not listed on the production app service.
- `go mod tidy` shows newer releases of two gained modules (`google/jsonschema-go` v0.4.4, `segmentio/asm` v1.2.1); the SDK pins v0.4.3 and v1.1.3, which were kept.
- A test transport built on `httptest.ResponseRecorder` returns a response after the request's context ends, where a network transport returns the context's error; the tool package's test transport returns the error.

## Quality checks

- `go test -count=1 ./internal/mcpserver/`: pass.
- `go test -count=1 -run '^(TestMCPTransport|TestMCPProtocol|TestProblemTypesMatchClient)$' ./internal/api/`: pass (no database).
- `go test -count=1 -run '^(TestMCPHTTP|TestCreateAPIKey_...)$' ./internal/api/`: pass (one database container).
- Guards, once: `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestOpenAPISecurity_APIKeyScopesMatchEnforcement`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`, and `TestProductionAppReceivesEverySetting` in `docker`: pass; `openapi.json` unchanged.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/mcpserver/... ./internal/config/...`: 0 issues. `govulncheck ./internal/mcpserver/... ./internal/api/...`: no vulnerabilities.
- Full suite: not run.
