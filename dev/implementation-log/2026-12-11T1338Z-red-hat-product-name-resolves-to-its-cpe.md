# Red Hat product name resolves to its CPE

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a second-round review finding on the pull request: a CPE-less Red Hat entry formed a release of its own even when another entry of the record gave its product a CPE

## What was built

| Change | File | Description |
|---|---|---|
| Release resolution | `internal/fixstatus/assemble.go` | `redHatProductEcosystems` maps each product name of a Red Hat record to the distinct ecosystems its entries' Red Hat CPEs give (affected_release and package_state). `redHatEcosystem(cpe, productName, byProduct)`: a Red Hat CPE names the release; otherwise a product name with exactly one CPE ecosystem in the record takes it; otherwise `Red Hat:<product_name>`; with neither a CPE nor a name the entry is skipped. `redHatCPEEcosystem` is the CPE-only mapping. |
| Docs | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts`, `PLAN.md` §9.4 | The `ecosystem` field and §9.4 state the rule. |
| Tests | `internal/fixstatus/assemble_test.go` | One record with a RHEL 8 fix under its CPE and a CPE-less RHEL 8 package state gives one `Red Hat:enterprise_linux:8` release; an OpenShift product name with two CPEs keeps its CPE-less entry under `Red Hat:Red Hat OpenShift Container Platform 4`. `TestRedHatEcosystem` covers the resolution, including a foreign CPE. |

## Key decisions

- **Only exactly one CPE resolves.** A product name that two CPEs share (a product with several streams) does not say which one the CPE-less entry belongs to, so the name is kept rather than guessing.
- **The map is per record.** It is built from the one Red Hat enrichment of the CVE, as the finding specifies; it does not learn product-to-CPE pairs across CVEs.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ ./internal/store/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `golangci-lint run --allow-parallel-runners` on `internal/fixstatus` and `internal/api`: 0 issues.
- `npm run type-check`: pass. `npm run test:unit`: 47 files, 619 tests pass.
