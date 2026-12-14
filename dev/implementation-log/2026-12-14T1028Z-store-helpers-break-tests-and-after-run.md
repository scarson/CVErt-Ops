# Store-level TestDB helpers: break tests and after-run

**Date:** 2026-12-14
**Branch:** `claude/test-audit-store-helpers`
**Plan:** `dev/plans/2026-12-14-store-testdb-helpers-plan.md` (test-suite audit, infra area, D8 unit 7)

## Break tests

All six ran after the helpers were committed (`87bfc0b0`). Each started from a clean tree and was restored with `git checkout -- internal/testutil/must.go`, and the tree was clean after the last one. Logs are `20261214T1025..1027Z-infra-u7-break<N>.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`.

1. `MustCreateAlertRule` creates an `active` rule: `rule = name "critical rule" status "active" logic "and", want critical rule, draft, and`.
2. `SetOrgSuspended` always suspends: `org is still suspended after SetOrgSuspended(false)`.
3. `CountPendingDeliveries` drops the channel condition and its argument: `CountPendingDeliveries(R, C) = 3, want 2`.
4. `MustCreateOrgMember` adds no membership: `membership role = <nil>, want admin`.
5. `MustIngest` ingests under source `mitre`: the test reports a `cve_sources` row with `SourceName:mitre` where it wants one `nvd` row.
6. `ReadEncryptionSentinel` returns the bytes with the first one flipped: `ReadEncryptionSentinel = b030fd..., want the stored ...`.

## After-run

- The baseline list plus the six tests: 80 cases pass (`20261214T102744Z-infra-u7-after.jsonl`).
- `diff-cases` against the baseline (`20261214T102336Z-infra-u7-before.jsonl`): REMOVED 0, ADDED 6, STATUS_CHANGED 0.

The plan's status table and banner record the commit. Its Discoveries note that the copies matched as expected.
