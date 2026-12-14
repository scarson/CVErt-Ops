# Build the automemlimit import for Linux only

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-cmd-memlimit`
> **Plan:** `dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md`, Phase 1 (test-suite audit finding AN-41 in `dev/test-suite-audits/2026-12-14/inventory-cmd-cvert-ops.md`; approved by Sam, recorded in the audit's `DECISIONS.md`)

## What was built

| Change | Files | Description |
|---|---|---|
| Linux-only memory limit import | `cmd/cvert-ops/main.go`, `cmd/cvert-ops/memlimit_linux.go` | The blank import of `github.com/KimMachineGun/automemlimit` and its comment move to a file whose `_linux` suffix limits it to Linux builds. The container image is built with `GOOS=linux` (`docker/Dockerfile:39,47`), so the shipped binary still sets GOMEMLIMIT from the cgroup limit. |

## Key implementation decisions

- **File-name build constraint, no `//go:build` line** — the `_linux.go` suffix is the constraint Go applies by name.
- **Why:** the package's `init` logs `ERROR failed to set GOMEMLIMIT ... cgroups is not supported on this system` on any system without cgroups, including every run of the `cmd/cvert-ops` test binary on Windows, and the project requires pristine test output.

## Quality checks

- **Imports per GOOS:** `go list -f '{{.Imports}}' ./cmd/cvert-ops` exits 0 for linux, windows and darwin; the package is listed for linux only.
- **Builds:** `GOOS=linux go build` and the host build succeed (outputs in the session scratchpad). `GOOS=linux go vet ./cmd/cvert-ops`: clean.
- **Test output:** `TestServeCmd_HasSkipAutoMigrateFlag` through `test-targeted`: the GOMEMLIMIT line appears once before (`20261214T073831Z-cmd-memlimit-before.jsonl`) and not at all after (`20261214T075210Z-cmd-memlimit-after.jsonl`).
- **golangci-lint** `--allow-parallel-runners ./cmd/cvert-ops/...`, for the host and for `GOOS=linux`: 0 issues.
- **Full suite:** not run since `17b2543a`.
