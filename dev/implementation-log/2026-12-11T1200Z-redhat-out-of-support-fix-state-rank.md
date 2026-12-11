# Red Hat "Out of support scope" fix state rank

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release); review follow-ups to the Red Hat release date, fix-advisory prefix and fix status mapping commits

## What was built

| Change | Files | Description |
|---|---|---|
| Rank for "Out of support scope" | `internal/feed/redhat/adapter.go` (`fixStatePriority`, `worstFixState` comment) | The state had no entry, so `worstFixState` treated it as unknown (priority 0) and reported it as worse than "Affected" in `vendor_fix_state`. It now ranks below "Will not fix" and above "Fix deferred". The other five states keep their order; their numbers moved up by one where needed. |
| Wider tracker-prefix guard | `internal/check/advisory_test.go` (`TestFixAdvisoryPrefixesExcludeTrackerRecords`) | The test also checks that no fix-advisory prefix overlaps `BELL-CVE-` (BellSoft Alpaquita) or `CGA-` (Chainguard), per-vulnerability records whose published date is not a fix date. `distroCVEPrefixes` is unchanged. |
| Comment accuracy | `internal/fixstatus/status.go` (`redHatFixStates`) | The comment says the keys are matched exactly on Red Hat's title-case values. It no longer claims agreement with the adapter. |

## Key implementation decisions

- **Why below "Will not fix" and above "Fix deferred":** in both "Will not fix" and "Out of support scope" no fix is coming, but "Will not fix" is an assessed decision while an out-of-support product was not assessed. A deferred fix may still ship, so "Fix deferred" ranks better. This is the same adjacency as the fix-status release order (`will_not_fix` then `out_of_support`).
- `vendor_fix_state` changes only for CVEs whose package states include "Out of support scope" beside a worse known state, and only when Red Hat re-sends them. No re-ingest is forced.

## Quality checks

- **Tests:** three new cases in `TestDetailToPatch_WorstCaseFixState`. Before the fix, "Affected wins over Out of support scope" and "Will not fix wins over Out of support scope" failed with `VendorFixState = "Out of support scope"`. After: `go test ./internal/feed/redhat/ ./internal/check/ ./internal/fixstatus/ -count=1` passes (whole packages, no database).
- **golangci-lint** (the three packages): 0 issues.
