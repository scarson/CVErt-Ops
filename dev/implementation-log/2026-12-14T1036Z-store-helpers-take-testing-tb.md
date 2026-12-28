# Store-level TestDB helpers take testing.TB

**Date:** 2026-12-14
**Branch:** `claude/test-audit-store-helpers` (PR #413)
**Plan:** `dev/plans/2026-12-14-store-testdb-helpers-plan.md` (test-suite audit, infra area, D8 unit 7)

## What changed

The store-data session answered the signature question at about 10:34Z, after the PR was open. Its answer matched the built helpers except for two changes, both applied:
- **`testing.TB`.** The six helpers take `testing.TB` instead of `*testing.T`.
- **Pool named.** Each doc comment names the pool the helper uses. All six use the superuser store, because none of them is about RLS.

Its other points were already true:
- `MustIngest` goes through `merge.Ingest` only.
- `MustCreateOrgMember` takes an existing user and returns nothing.
- No helper calls `t.Setenv` or `CaptureDefaultLog`.

It does not need `ReadEncryptionSentinel`, which stays for the `cmd/cvert-ops` copy.

## Quality checks

- The six tests and `TestGoldenPatch_NVDInParallelTest` pass: 7 cases (`20261214T103549Z-infra-u7-tb.jsonl`).
- `golangci-lint run ./internal/testutil/...`: 0 issues.
