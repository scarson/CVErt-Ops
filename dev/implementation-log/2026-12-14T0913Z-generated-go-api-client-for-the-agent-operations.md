# Generated Go API client for the agent operations

> **Date:** 2026-12-14
> **Commits:** `b0fae42e`..`1eb1500c` on `feat/generated-api-client` (branched from `dev` at `40732f8b`)
> **Plan:** `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`, section "Slice 1: generated client"; generator facts in `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, section 9

## What was built

| Feature | Files | Description |
|---|---|---|
| Tools module | `tools/go.mod`, `tools/go.sum` | Separate module with one `tool` directive, oapi-codegen v2.9.0. Not referenced from the root module. |
| Generated client | `internal/apiclient/gen/` (`generate.go`, `oapi-codegen.yaml`, `overlay.yaml`, `client.gen.go`, 6196 lines) | Client and models for the eighteen operations the wrapper calls. The overlay removes `null` from the six nullable enums' value lists. |
| In-step guard | `instep_test.go` | `TestClientInStep` runs the pinned generator and compares its standard output with `client.gen.go`. `TestClientMakesNoUnionMerge` checks for no union and no JSON merge. |
| Operation list guard | `operation_ids_test.go` | `TestConfiguredOperationIDs`: unique, each resolves once in `openapi.json`, equal to the eighteen written out in the test. |
| Import boundary | `boundary_test.go`, `.golangci.yml` | `go list -deps ./internal/apiclient/...` holds no server package; a `depguard` rule for direct imports. |
| Behaviour tests | `behaviour_test.go`, `helpers_test.go` | The behaviours the wrapper relies on, asserted against an `httptest` server. |

## Key implementation decisions

- **Denied package list** is the 2026-11-13 design's section 7.3 list (`internal/api`, `internal/store`, `internal/config`, `web`, `github.com/jackc/pgx`, `database/sql`) plus `internal/merge`, which the generated client plan names. Each entry denies the packages below it too; `database/sql` is denied alone so `database/sql/driver` (imported by `google/uuid`) stays allowed.
- **depguard entries come in `$` and `/` pairs** for repository paths: depguard matches by string prefix, so a plain `internal/api` would also deny `internal/apiclient`.
- **The large-integer test asserts both forms**: the `WithBody` form keeps 9007199254740993, and the typed form (conditions decoded into `any`) does not. The second assertion records why the wrapper must use the raw form.
- **The undecodable-body test also calls `ParseWhoamiResponse`** to show it returns `nil, err` and drops the bytes, which is why the wrapper reads raw responses. No test names a problem response accessor.

## Gotchas discovered

- **`bodyclose` does not follow a helper that closes the body**, and flags a helper that returns `*http.Response`. The test helper `send` takes a closure, closes the body itself and returns only the status code and the bytes.
- **`go mod tidy` adds `go.sum` lines for modules the root does not link**: `github.com/oapi-codegen/nullable` (only the runtime's own tests import it) and `go.mod`-only hashes for `go-jsoncommentstrip`, `doublestar`, `juju/gnuflag` and `spkg/bom`. `go list -e -deps ./...`, with and without `-test`, names none of them.

## Quality checks

- **Generator output:** none on stderr; no warnings.
- **golangci-lint run --allow-parallel-runners ./internal/apiclient/...:** 0 issues. A temporary file importing denied packages confirmed the depguard rule reports `database/sql`, `internal/config`, `internal/merge` and `internal/store/generated`, and not `database/sql/driver` or `internal/apiclient/gen`.
- **govulncheck ./internal/apiclient/...:** no vulnerabilities found.
- **Tests:** `go test -count=1 ./internal/apiclient/gen/`: red run with a client generated without the overlay (`TestClientInStep` and `TestNullableEnumsRejectNilString` failed for that reason), then 16 tests pass. No test starts a container. The full suite was not run.
