# Plan for the caller-helper drift guard

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-drift-guard-plan.md` | Three phases: a test that compares what `firstUser` and `user` create with what HTTP registration and login create, in two fresh databases with the same default server config, with five break tests; a non-fatal `sendAuthed` under `doAuthed` so the worker goroutines of `TestAcceptInvitation_ConcurrentAccept` stop reaching `t.Fatalf`; lint and PR. Assigned by the orchestrator (decision D10, items 2 and 4). |

## Key decisions

- The guard is serial: HTTP registration with SMTP unset logs a warning, which the test captures and asserts with `CaptureDefaultLog`, and that forbids `t.Parallel`. Giving one side an SMTP host would break the requirement that both sides use the same default config.
- It reads membership with an unfiltered count on the superuser pool, because `ListUserOrgs` and `/auth/me` leave out deactivated memberships; and it runs `signInSteps` on the helper users, which never log in.
- Plan review: two rounds by Astra (turns 9 and 10); the second found only minor corrections, applied.

## Quality checks

- Docs only.
