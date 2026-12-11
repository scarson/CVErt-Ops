# Red Hat entries named by product name

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release; its release rule names `package_state[].cpe`/product name); fix for a review finding on the pull request: Red Hat entries without a Red Hat CPE were dropped

## What was built

| Change | File | Description |
|---|---|---|
| Release fallback | `internal/fixstatus/assemble.go` | `redHatEcosystem(cpe, productName)`: a Red Hat product CPE names the release as before; without one (no CPE, another vendor's CPE, a CPE 2.3 string, or nothing after the `cpe:/a:redhat:` prefix) the entry goes under `Red Hat:` plus its `product_name` verbatim, such as `Red Hat:Red Hat Quay 3.12`, distribution `Red Hat`. Entries with neither stay skipped. Both `affected_release` and `package_state` read `product_name`, which the Red Hat adapter already stores. |
| API doc | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | The `ecosystem` field describes the product-name form. |
| Tests | `internal/fixstatus/assemble_test.go` | Product-name-only `affected_release` and `package_state` entries, a CPE that wins over a product name, and entries with neither. `TestRedHatEcosystem` takes the product name. |

## Key decisions

- **"No Red Hat CPE" includes another vendor's CPE.** The Red Hat Security Data API lists Red Hat products, so its product name names a Red Hat product even when the CPE field is malformed or foreign. An entry is skipped only when it has neither a Red Hat CPE nor a product name.
- **The product name is used verbatim.** It is not mapped to a CPE-style release, so such a release never groups with a CPE-named one for the same product. That matches how Red Hat API releases already stay separate from OSV's stream releases.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
