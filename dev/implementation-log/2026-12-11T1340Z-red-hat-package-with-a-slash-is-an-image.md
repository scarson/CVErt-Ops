# Red Hat package with a slash is an image

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); fix for a second-round review finding on the pull request: an image tag shaped like epoch:version-release, such as `quay/image-0:9.4-minimal`, was read as an RPM

## What was built

| Change | File | Description |
|---|---|---|
| Image before NEVRA | `internal/fixstatus/assemble.go` | `splitRedHatPackage` tries `parseNEVRA` only for a string without `/`. An RPM name never holds a `/`, so a string with one is read by the image rule: `quay/image-0:9.4-minimal` gives `quay/image-0`, `9.4-minimal`, kind `unknown`. |
| PLAN.md | §9.4 | States the rule. |
| Tests | `internal/fixstatus/assemble_test.go` | `TestSplitRedHatPackage` adds `quay/image-0:9.4-minimal` and `ubi9/ubi-minimal-1:9.4-1227.1726694542`, which `parseNEVRA` alone accepts. |

## Key decisions

- **`parseNEVRA` itself is unchanged.** It checks the NEVRA syntax; the `/` rule is about which strings are images, so it sits in `splitRedHatPackage`, before the NEVRA attempt.
- **No spec change.** The `package_kind` and `fixed_version` descriptions already describe images in general terms, so `openapi.json` and `schema.d.ts` did not change.

## Quality checks

- `go test ./internal/fixstatus/`: pass.
- `go test ./internal/api/ ./internal/store/ -count=1 -timeout=600s -run FixStatus`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/fixstatus/...`: 0 issues.
