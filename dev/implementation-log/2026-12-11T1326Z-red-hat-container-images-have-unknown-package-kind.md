# Red Hat container images have unknown package kind

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); follow-up to the first review round on the pull request: Red Hat container image entries were labelled `package_kind: source`

## What was built

| Change | File | Description |
|---|---|---|
| Red Hat kinds | `internal/fixstatus/assemble.go` | `splitRedHatPackage` also returns the kind: `source` only for a NEVRA (an RPM), `unknown` for an image or any other string. `redHatStateKind` makes a `package_state` entry `unknown` when its name has a `/` (an image repository such as `rhoai/odh-mlflow-rhel9`), `source` otherwise. The kind is set when the entry key is built (`entryKey.kind`), for OSV entries too (`osvKind`), and `buildPackage` reads it from the key. |
| API doc | `internal/api/cves_fix_status.go`, `openapi.json`, `web/src/lib/api/schema.d.ts` | The `package_kind` description states the rules without naming distributions, so it does not repeat `ecosystem.NamesSourcePackages`. |
| PLAN.md | §9.4 | States the Red Hat kind rule. |
| Tests | `internal/fixstatus/assemble_test.go` | The Quay image fix, the product-name case's image fix and `rhoai/...` package states, and the no-version fixes expect `unknown`. `TestSplitRedHatPackage` checks the kind of each form. |

## Key decisions

- **The kind is part of the entry key.** It follows from the source and the package string, so two statements about one package always have the same kind and the key is never split by it.
- **An empty `package_state` name is `source`.** It has no `/`; the rule only marks names with a `/` as images.

## Quality checks

- `go test ./internal/fixstatus/ -count=1`: pass.
- `go test ./internal/api/ -count=1 -timeout=600s -run 'FixStatus|OpenAPI|KeyScope'`: pass.
- `golangci-lint run --allow-parallel-runners` on `internal/fixstatus` and `internal/api`: 0 issues.
- `npm run type-check`: pass. `npm run test:unit`: 47 files, 619 tests pass.
