# Lists fixes only per release

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a review finding on the pull request: Red Hat releases built from the Red Hat Security Data API were marked as listing fixes only, though that API lists unfixed and not affected packages

## What was built

| Change | File | Description |
|---|---|---|
| Per-release flag | `internal/fixstatus/assemble.go` | `lists_fixes_only` is true only when `ecosystem.ListsFixesOnly(ecosystem)` holds and no package entry of the release has `source: redhat`. A Red Hat API release is false; an OSV-only Red Hat stream such as `Red Hat:enterprise_linux:9::appstream` stays true. |
| API doc | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | The field describes the per-release rule. |
| Frontend note | `web/src/components/cve/CveFixStatus.vue` | The fixes-only note sits in each release card whose `lists_fixes_only` is true and reads "This release's data lists fixed packages only; a package missing here is not evidence that it is unaffected." The per-distribution note and its group flag are removed. |
| Tests | `internal/fixstatus/assemble_test.go`, `internal/api/cves_fix_status_test.go`, `web/src/components/cve/__tests__/CveFixStatus.test.ts` | Releases with Red Hat entries expect false; a new case has an OSV-only stream (true) beside a Red Hat API release and a mixed stream (both false). The seeded endpoint test expects false for `Red Hat:enterprise_linux:8` of CVE-2025-14174. |

## Key decisions

- **One Red Hat entry makes the release not fixes-only.** The rule follows the source of the data: the Red Hat Security Data API reports states for the packages it assessed in that product, so an absent package there is not hidden by a fixes-only feed. A mixed release (OSV stream entries plus a Red Hat API entry under the same ecosystem) is therefore false.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `npx vitest run` on `CveFixStatus.test.ts` and `CveDetailView.test.ts`: 84 tests pass.
