# Fix status package kind from OSV evidence

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a review finding on the pull request: every OSV entry was labelled `package_kind: binary`

## What was built

| Change | File | Description |
|---|---|---|
| Source-package distros | `internal/ecosystem/ecosystem.go` | `NamesSourcePackages(ecosystem)` reports whether a distro's OSV records are known to name source packages: Alpaquita, Alpine, Debian and Ubuntu (all Ubuntu streams). The comment records the evidence. |
| Package kind | `internal/fixstatus/assemble.go` | `package_kind` is `source` for Red Hat entries and for OSV entries of those distros, and `unknown` for OSV entries of any other distro. The `binary` value is removed: no data source is known to produce it. |
| API enum | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | `package_kind` enum `source,unknown`, with a description of each. `TestFixStatusEnumTagsMatchConstants` pins it to the constants. |
| Frontend label | `web/src/components/cve/CveFixStatus.vue` | Source column reads "OSV, source package" or "OSV, package kind unknown". |
| Tests | `internal/ecosystem/ecosystem_test.go`, `internal/fixstatus/assemble_test.go`, `internal/api/cves_fix_status_test.go`, web tests | The seeded endpoint test asserts `source` for the CVE-2025-14174 Debian 12 and Ubuntu 22.04 entries. |

## Key decisions

- **Evidence.** The OSV golden archive `internal/feed/osv/testdata/golden/all.zip` (68 records) was read with `jq` in a scratch directory. Every affected entry of the four distros has a purl with `arch=source`: Alpaquita 3 (`pkg:apk/alpaquita/...?arch=source&distro=...`), Alpine 8 (`pkg:apk/alpine/...?arch=source`), Debian 34 (`pkg:deb/debian/...?arch=source`) and Ubuntu 293 (`pkg:deb/ubuntu/...?arch=source&distro=...`, Pro, FIPS, Realtime and BlueField streams included). The archive holds no OSV record of AlmaLinux, Red Hat, Rocky Linux, SUSE, openSUSE, Wolfi, Chainguard or the other distros, so their kind is `unknown`. `Root:*` records have no purl, and Root is not a distro in `ecosystem.IsDistro`, so it does not reach the view.
- **`binary` removed rather than kept.** With the evidence above nothing produces it. An enum value that is never sent would make clients handle a case that cannot happen. It can be added back with the distro whose data shows binary package names.

## Quality checks

- `go test ./internal/fixstatus/ ./internal/ecosystem/`: pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `npx vitest run` on `CveFixStatus.test.ts` and `CveDetailView.test.ts`: 83 tests pass. `npm run type-check`: pass.
