# Record API-U3 phases 1 to 4 in the plan

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u3-shared-smtp-plan.md` | Phases 1 to 4 marked done or committed: `b2850cbd`, `60d39568`, `222586c6`; Phase 1 was runs only. Phase 5 claimed, with its timing pair, race run and lint done. Two discoveries recorded: `TestResendVerification_SMTPFailure` needs no change, and the after-run is slower because real mail is now delivered and waited for. |

## Quality checks

- **Timing pair**: `api-u3-before-2` on the base `58efbcbc`, in a detached worktree, removed afterwards; `api-u3-after` on the final tree.
  - Both: PASS, 27 cases. `diff-cases` SAME against each other and against `api-u3-before`.
  - Package elapsed 7.36 s and 9.18 s; control 0.84 s and 0.72 s.
  - Inbucket containers: 3 and 1.
  - Host port 1025 was not listening.
- **Race** (`api-u3-race3`): 27 × 3 passes, no `DATA RACE`.
- `golangci-lint`: 0 issues.
