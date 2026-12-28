# SMTP sink break tests and inventory correction

**Date:** 2026-12-14
**Branch:** `claude/test-audit-smtp-sink`
**Plan:** `dev/plans/2026-12-14-shared-smtp-sink-plan.md`, Phases 2 and 3 (test-suite audit, infra area, shared SMTP sink unit)

## Break tests

All seven ran after the green implementation was committed. Each started from a clean tree and was restored with `git checkout -- <file>`, and `git status --short` was empty after the last one. Logs are `20261214T0918..0920Z-infra-smtp-break<N>.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`.

1. `closeSharedContainers` skips the SMTP termination: `containers left with the marker label after teardown: [4cd4d566...]`. The test's emergency cleanup removed the container.
2. `NewMailbox` uses a fixed name. Two failures: `mailbox name "mbx0000000000000000" returned twice`, and `mailbox b holds [{... Subject:only for a}], want none`.
3. The headers field is tagged `json:"headers"`, as `internal/notify` tags it: `message "first" has X-Cvert-Test [], want [one]`. This is live evidence that notify's header-injection loop sees no headers.
4. `waitForMessages` returns after the first list. Two failures: `waitForMessages returned 1 messages, want 2`, and `server saw 1 list requests, want at least 3`.
5. `get` starts without the Once: `start ran 8 times for eight concurrent first callers, want 1`.
6. `startSMTP` has no deferred termination: `inspect the failed container 262d05e5... = <nil>, want not found`. The test's cleanup removed the container.
7. `ListMessages` returns nothing: `ListMessages on a = [], want the received message {...}`.

## Inventory correction

In `dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 7, the SMTP row said that two addresses differing only in domain never share a mailbox. They do share one, because Inbucket names a mailbox by the lower-cased local part. The row now says so, and says that the random local part is what isolates tests.

## After-run

- The baseline list plus the 13 new tests: 74 cases pass (`20261214T092031Z-infra-smtp-after.jsonl`).
- `diff-cases` against the baseline (`20261214T091339Z-infra-smtp-before.jsonl`): REMOVED 0, ADDED 13, STATUS_CHANGED 0.
