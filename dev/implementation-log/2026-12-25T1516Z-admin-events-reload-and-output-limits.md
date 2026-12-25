# Security events stored with their actions, worker reload, output limits

> **Date:** 2026-12-25
> **Commits:** from `19b14105` on `claude/admin-events`

## What was built

| Feature | Files | Description |
|---|---|---|
| Events of signed-in people | `internal/secure/writer.go`, `events.go`, `internal/store/security_events.go`, `internal/api/admin_*.go` | Every action of a site admin, and every other action a signed-in person takes that has an event type, is stored without a limit. Site admin actions, MFA resets and forced password resets store it in their own transaction. |
| Other events | `internal/secure/writer.go` | Critical events have a limit for each account they name and a queue of their own. Background writes use at most a quarter of the connection pool. One `security.events_left_out` per type and minute gives the number of events that were not stored. |
| `import-bulk` | `cmd/cvert-ops/main.go` | Fails with a message and exit code 1. |
| MCP rate accounting | `internal/api/mcp.go`, `mcp_transport.go` | A `tools/call` that sends no API request spends one org token. |
| Worker reload | `cmd/cvert-ops/main.go`, `reload.go`, `signing_keys.go` | SIGHUP reloads the encryption keys, `SMTP_*` and `LOG_LEVEL` in the standalone worker. |
| Signals during migration | `cmd/cvert-ops/main.go` | `serve` and `migrate` finish the running migration, apply no other and exit with an error. |
| Two processes that migrate | `cmd/cvert-ops/main.go` | The second waits with `pg_try_advisory_lock` until the first has finished. |
| Shutdown time | `docker/compose.yml` | The app gets 90 seconds, which covers everything `serve` waits for. |
| End of a SCIM exemption | `internal/store/scim_roles.go`, `internal/api/orgs.go` | The member gets the highest role and the CVErt Ops groups that their SCIM groups map, in the same transaction. |
| Gemini output limits | `internal/ai/gemini.go`, `internal/api/ai.go` | Each call names its most output tokens; an answer cut off there is a 502. |
| Gemini default model | `internal/config/config.go`, `internal/ai/gemini.go` | `gemini-3.5-flash-lite`, with requests that fit the Gemini 3 models. A model that the API does not have is named in the log and in the answer. |

## Key implementation decisions

- **An event that cannot be stored:** an action whose store method takes the event fails with 500 and changes nothing. A config reload cannot be undone, so it answers 200 and says that the event is missing. Any other action succeeds, and the server log has the whole event. Syslog goes through the existing queue, so a slow server delays no request.
- **`secure.IsAction` decides, not the caller:** the event types of actions are one list in `events.go`, and `Write` sends them past the limiter.
- **Left-out events are counted, not kept:** a row for each would let a flood fill the table; one row per type and minute does not. A count that cannot be stored goes into the next summary.
- **Background writes wait for a connection in memory:** 1,000 events of each kind can wait, for up to 10 seconds, while few connections write them. More connections would take them from the requests.
- **golang-migrate's `GracefulStop` is not used:** two of its goroutines share the flag it sets without synchronisation, and it reads migrations ahead. `migrateUp` calls `Steps(1)` and looks at the signal between two migrations.
- **The MCP charge comes with the answer:** only then is it known that no API request was sent. `toolCallCharge` wraps the response writer, so the refusals of the endpoint, the SDK and the tool layer take one path, and an empty bucket gives the 429 that other messages get.
- **A member whose groups map no role keeps their role** when the exemption ends: the default role would demote a member whom no SCIM group manages.
- **A SCIM-managed membership whose mapping is gone stays** when an exemption ends, as it does for other members when a SCIM group is deleted.
- **A refund needs a call without output:** timeouts, calls whose client left and responses that cannot be read stay charged, because their token counts are unknown.
- **6,144 tokens for thinking:** the vendor counts thinking against the output limit, and a limit fit for the answer alone would cut off every answer of a model that thinks.
- **No temperature and no thinking level in the requests:** Gemini 3.5 and later ignore the first. The models differ in the levels they take, and the default model already uses the lowest, `minimal`.
- **A condition's `value` has an `anyOf` of its four types in the response schema:** Google documents that form, and a schema without a type is not documented.

## Gotchas discovered

- A session that waits inside `pg_advisory_lock` keeps a snapshot open, and `CREATE INDEX CONCURRENTLY` waits for every open snapshot. A process that held the migration lock while it built an index and one that waited for the lock ended in a deadlock error, with the schema version dirty.
- Postgres goes on with a `CREATE INDEX CONCURRENTLY` after the process that sent it was killed, and its session keeps the migration lock until then.
- `signal.NotifyContext` keeps catching signals after the first one. `context.AfterFunc(ctx, stop)` gives the second signal its default effect, which ends the process.
- The Go MCP SDK writes a JSON-mode answer once, at its end, from another goroutine than the handler's, and writes nothing when the client has left. The charge is therefore settled again after `ServeHTTP`.

## Quality checks

- **go build ./..., go vet ./internal/... ./cmd/...:** clean
- **golangci-lint:** 0 issues in `cmd`, `internal/api`, `internal/store`, `internal/secure`, `internal/ai`
- **Tests:** `cmd/cvert-ops`, `internal/secure`, `internal/ai`, `internal/mcpserver` and `internal/apiclient/gen` whole, and the matching tests of `internal/api` and `internal/store`, pass after the merge of dev. The whole suite runs in CI.
- **Deliberate breaks:** 38 changes to the code, each caught by a test
