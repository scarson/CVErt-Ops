# Group rows on removal: codex review round 3

> **Date:** 2026-12-13
> **Branch:** `claude/group-rows-on-removal-1b8508` (PR #299)
> **Plan:** follows `2026-12-13T0622Z-group-rows-on-removal-codex-review-round-2.md`

## What was built

The third and last `codex exec --yolo` review confirmed that every SCIM path passes the right SCIM group to the notification sync, after the SCIM group row has been committed, and that each regression test fails at its intended assertion against the code it guards. It reported three findings. Two are fixed; the third is left for Sam to decide (see Decisions).

| Finding | Change | File |
|---|---|---|
| `TestNotifSync_Add_AlreadyManualMember` and `TestNotifSync_SoftDeletedTargetGroup` did not put the user in the SCIM group, so the add was skipped before it reached what each test checks (the `ON CONFLICT` that keeps a manual membership, and the active-group check). | Both tests add the user to the SCIM group first. The soft-delete test now fails when the active-group check in `syncNotifGroupAdd` is removed (checked). | `internal/api/scim_notif_sync_test.go` |
| The `AddGroupMemberSCIMManaged` comment and the round 2 entry said a SCIM request still running from before a removal adds nothing for a rejoined user. It does add them if the IdP has put them back in the SCIM group, which is correct. | Both say so. | `internal/store/queries/groups.sql`, `2026-12-13T0622Z-group-rows-on-removal-codex-review-round-2.md` |

## Decisions

- Open, for Sam: the SCIM group mapping PATCH (`internal/api/scim_admin.go`) reads the SCIM group's members, then runs `recomputeSCIMRole` for each in separate transactions. If a listed user is removed and rejoins in between, the recomputation finds them in no SCIM group and writes the SCIM default role. Codex rated this blocking because, for one case, `dev` gives a better result: with a group mapping changed to `viewer` and a `member` default, `dev`'s leftover SCIM row keeps the rejoined user at `viewer`, and this branch gives `member`. Without any race, `dev` gives every rejoined user the old mapped roles at each recomputation, including roles above the one they rejoined with. The fix is to run the recomputation in one store transaction that locks the membership row (`FOR NO KEY UPDATE`), checks that the user is still in the SCIM group being acted for, and then reads the groups and writes the role. That moves `recomputeSCIMRole` out of the API layer into the store, which rewrites existing code, so it was not done without approval.

## Quality checks

- `go test ./internal/api/ -count=1 -run 'TestNotifSync'`: pass.
- Mutation check: with the active-group check in `syncNotifGroupAdd` disabled, `TestNotifSync_SoftDeletedTargetGroup` fails; restored.
