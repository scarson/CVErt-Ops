# API client, MCP server and rule message follow-ups

> **Date:** 2026-12-22
> **Commits:** on `claude/client-message-follow-ups`, from `b9884d16`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Record IDs | `internal/apiclient/operations.go`, `cmd/cvert/cves.go`, `internal/mcpserver/advisory.go` | The three lookups by ID refuse a blank ID, `.` and `..` with an `InputError` before anything is sent (`RecordIDFault`). `get_advisory` answers `invalid_input` with field `id`; the CLI uses the same function before it reads its configuration |
| Certificate in the tool list error | `internal/mcpserver/stdio.go` | While the server's TLS certificate cannot be verified, `cvert mcp` answers `tools/list` with a JSON-RPC error that holds `CertificateFault`'s fixed text |
| Tool descriptions | `internal/mcpserver/` | `add_watchlist_item`, `get_fix_status`, `search_advisories` and `get_advisory` are under 4,096 characters, and a test holds every description under its limit |
| Rule value messages | `internal/alert/dsl/validator.go`, `internal/jsontype/mismatch.go` | A condition value of the wrong JSON type reads "value must be a number, not a string", with the position for a list item ("value[1] must be a string, not a number"). A condition without a value reads "value is missing". A string that is not a time reads "value "soon" must be a valid RFC 3339 time, such as 2026-12-01T00:00:00Z" |

## Key implementation decisions

- **The ID check is in the client,** so that every caller of a lookup has it.
- **Two limits for descriptions.** Claude Code cuts a description at 4,096 characters when it loads the tool upfront and at 16,384 when it loads it through tool search (https://code.claude.com/docs/en/mcp, "For MCP server authors", read on 2026-12-22; since v2.1.296 and v2.1.295, and `CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH` replaces both). `check_components`, `list_alert_events`, `validate_rule` and `dry_run_rule` are held to the second limit, and the test says why for each: the generated rule language alone has 5,760 characters.
- **Forms of an input moved to the input schema** where the schema already described the member, because the limit is on the description.
- **Values are decoded with `encoding/json/v2`** in `decodeScalar` and `decodeStrings`, whose error holds the kind and position that `internal/jsontype` words. What is accepted is unchanged: the rule parser already refuses what v2 refuses and v1 does not. JSON null still reads as an empty list.

## Gotchas discovered

- **The generated client escapes a path parameter as one segment** (`url.PathEscape`), and the server decodes it to the same ID; a test holds the client's side for `/`, `?`, `#`, `%`, `;`, `,` and others. Only `.` and `..` cannot be escaped: URL resolution removes them.
- **`\s` in a Go pattern is ASCII only,** so `get_advisory`'s input schema admits a no-break space alone. The client's check uses `strings.TrimSpace`.

- **`sources_unavailable` does not always mean that entries are missing:** when only the Red Hat source record cannot be read, the server still gives the Red Hat entries. `get_fix_status` says that entries can be missing.
- **The unknown outcome rule names the REST path of the item list,** because an incomplete listing leaves the caller no other way to settle a write.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** all of `cmd/cvert`, `internal/apiclient`, `internal/mcpserver`, `internal/alert/dsl` and `internal/jsontype` pass, and the rule validation tests of `internal/api`. The full suites run in CI on the pull request.
