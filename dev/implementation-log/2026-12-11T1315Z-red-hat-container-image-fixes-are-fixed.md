# Red Hat container image fixes are fixed

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a review finding on the pull request: a shipped Red Hat container image fix was shown as `fixed_version_unknown`

## What was built

| Change | File | Description |
|---|---|---|
| Red Hat fixes | `internal/fixstatus/assemble.go` | Every Red Hat `affected_release` entry is `fixed`, dated by its `release_date`. `splitRedHatPackage` gives the name and fixed version: a NEVRA as before; a container image split at `@` (repository, digest), else at the first `:` after the last `/` (repository, tag or digest); otherwise the whole string as the name with a null `fixed_version`. |
| `fixed_version_unknown` meaning | `internal/fixstatus/status.go`, `internal/api/cves_fix_status.go`, `web/src/components/cve/CveFixStatus.vue` | The status now comes only from an OSV range with a last affected version and no fixed version. Its doc says it does not state whether a fix shipped; the UI label is "Fix version unknown". |
| Spec | `openapi.json`, `web/src/lib/api/schema.d.ts` | Regenerated for the status and `fixed_version` descriptions. |
| Tests | `internal/fixstatus/assemble_test.go`, `web/src/components/cve/__tests__/CveFixStatus.test.ts` | The Quay 3.12 fix from the Red Hat golden fixture of CVE-2026-27962 (RHSA-2026:4942, released 2026-03-18) gives `quay/quay-rhel8`, fixed in `sha256:56bcc55b...`, dated `distribution_advisory`. `TestSplitRedHatPackage` covers digests, tags, a registry port and strings with no version. |

## Key decisions

- **First colon after the last slash, not the last colon.** Red Hat writes the Quay image as `quay/quay-rhel8:sha256:<digest>`, with no `@`. Splitting at the last colon would give the name `quay/quay-rhel8:sha256` and the bare hex as the version. An image name after the last `/` holds no colon other than the tag separator, and a registry port sits before a `/`, so the first colon there is the separator.
- **A fix with no readable version keeps `fixed`, with a null `fixed_version`.** Red Hat lists it in `affected_release`, so a fix shipped. `buildPackage` leaves `fixed_version` null for a fixed entry with an empty version; OSV ranges never give one, since `FromRange` needs a fixed version for `fixed`.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `npx vitest run src/components/cve/__tests__/CveFixStatus.test.ts`: 45 tests pass.
