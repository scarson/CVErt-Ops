# Test-suite audit: the cleanup Sam approved

Carries out items that the test-suite audit of 2026-12-14 left for Sam (`dev/test-suite-audits/2026-12-14/DECISIONS.md`, top section). Sam approved them on 2026-12-28.

## What changed

- **EPSS:** `TestApply_InvalidGzipFails` and `TestApply_WarnsWhenModelVersionChanges` in `internal/feed/epss/adapter_test.go` replace three stubs that always skipped. `apply_integration_test.go` held only the stubs and is deleted. The third stub, the same-day skip, was already covered by `TestApply_SameDayCursorSkips`.
- **`TestNullByte_CVEEndpoint` deleted** from `internal/api/smoke_test.go`. It accepted every status but 200. `TestUnstorableTextRefusal_CVERoutes` sends the same kind of request to the same route of a server that stores the CVE, and requires the exact 400 problem.
- **Five store methods with no caller deleted,** with the sqlc queries that only they used: `AdminUpdateOrgTier`, `AdminSuspendOrg`, `AdminUnsuspendOrg`, `GetSCIMGroupByDisplayName` and `ListCVEs`. Production changes an org's tier and suspension through `AdminPatchOrg`, in one transaction, and lists CVEs through `SearchCVEs`.
- **Seeding rule:** `CLAUDE.md`, `AGENTS.md` and `dev/testing-pitfalls.md` section 9 (when to use the seeded corpus) allow `testutil.SeedTestCVE` for a test that needs only a minimal `cves` row. The helper's comment says what its row lacks.
- **Records:** the audit's findings and decisions, the archive probe plan and the `api` session's handoff now name the pull requests that merged.

## Checks of the new tests

Each break of `internal/feed/epss/adapter.go` failed the test named, and was then undone:

| Break | Failing test |
|---|---|
| The gzip error returns the old cursor and no error | `TestApply_InvalidGzipFails` |
| The gzip error is returned together with the old cursor | `TestApply_InvalidGzipFails` |
| The warning is logged as an error | `TestApply_WarnsWhenModelVersionChanges/changed_version` |
| The check for an empty previous version is removed | `TestApply_WarnsWhenModelVersionChanges/first_run` |
| The warning is never logged | `TestApply_WarnsWhenModelVersionChanges/changed_version` |

## Not done

- Whether each existing `SeedTestCVE` caller needs only a minimal row was not checked.
- `internal/alert/kept_ingest_measure_test.go` does not compile with its `keptingest` build tag: it calls `cveExists`, which commit `5e8b733c` removed. No default build or test includes the file. It was so before this change.
