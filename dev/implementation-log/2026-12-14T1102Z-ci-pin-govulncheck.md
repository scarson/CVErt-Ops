# CI: pin govulncheck

**Date:** 2026-12-14
**Branch:** `claude/test-audit-ci-workflow`
**Context:** test-suite audit of 2026-12-14, infra area, the CI unit, finding INFRA-22 (`dev/test-suite-audits/2026-12-14/inventory-ci.md`).

## What changed

The vulnerability scan installed `golang.org/x/vuln/cmd/govulncheck@latest`. Two runs of the same commit could therefore scan with different versions. It now installs `@v1.11.0`, pinned by version as `golangci-lint` is (`version: v2.15.0`).

## Dependency check (CLAUDE.md, Third-Party Dependencies)

These were checked from the project's GitHub repository on 2026-12-14:
- **Latest tag:** `golang/vuln` has `v1.11.0`, then `v1.10.0` and `v1.9.0`. The `v1.11.0` tag points at a commit dated 2026-12-10T15:22Z.
- **Maintenance:** the repository is not archived, and was last pushed 2026-12-10, so it is maintained. It is the Go team's own vulnerability tooling, and the module path has not moved.
- **Go version:** `v1.11.0`'s `go.mod` requires `go 1.26.0`. This repository uses Go 1.27.5, so `go install` builds it, and the CLAUDE.md note about govulncheck builds older than the module's Go does not apply.

## Quality checks

The PR's own CI run is the check. The "Vulnerability scan" job must install `v1.11.0` and pass.
