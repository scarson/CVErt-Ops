# Codex turn limit enforced by the tool; test-audit records after PRs #350 and #354

> **Date:** 2026-12-14
> **Commits:** one commit on `claude/beautiful-cannon-c521e3`
> **Plan:** none. The campaign's rules are `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Codex turn limit | `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (section 5), `DECISIONS.md` ("Codex turns at once") | The limit of two campaign Codex turns at once is applied by `codex-collab` itself from 08:02 UTC: session names starting `cvert-testaudit-` form a group, and `start` and `send` wait for a slot. The manual `mkdir` reservation is retired |
| Held files | `CAMPAIGN.md` (section 3) | The agent-access PR #335 merged at 08:02 UTC; three test files are released, the watchlist test files stay held by that session's follow-up PR |
| Order of the shared-helper work | `DECISIONS.md` (D8) | The infra session's order for `internal/testutil` accepted: `SeedCorpus` without `t.Setenv`, a corpus-seeded template database, one SMTP sink per binary, then the smaller helpers |
| Findings states | `FINDINGS.md`, `baseline-timings.md` | Results of PR #350 (automemlimit imported on Linux only) and PR #354 (six Vitest specs under node, `reka-ui` pre-bundled); a pointer from the baseline timings to the measured container-start and clone costs |

No code or test changed.

## Key implementation decisions

- **The limit moved into the tool because two rules written for agents both failed.** A check of `codex-collab list` before a start was not atomic, and the `mkdir` reservation that replaced it was still exceeded (four turns between 07:36 and 07:41 UTC). A limit that each launcher takes part in without doing anything cannot be skipped.
- **The group was created with a limit of one, not two.** One turn was already running when the group was set, and a turn launched before the group exists holds no slot. One counted slot plus that turn keeps the total at two. The limit goes to two when that turn ends.
- **PR #354 was merged on its PR body and the orchestrator's own check**, without a separate "ready" line from the Vitest session: the code diff is seven files, and `test-targeted diff-cases` run by the orchestrator on the session's logs gives 677 cases, none removed, added or changed.

## Gotchas

- The tool change was tested with a stub in place of Codex. The first real turns through it are the campaign's own, so a fault in it would stop every session's reviews. `codex-collab group remove --prefix cvert-testaudit-` restores the previous behaviour.
- PR #353's break test for the loopback guard sent one real request to NVD when the guard was switched off, and the test as written cannot fail on a host without network access. Both were sent back to the infra session before merge.

## Quality checks

Documentation only: no test or lint run for this commit. For PR #354 the orchestrator ran `test-targeted diff-cases` on existing logs (STATUS: SAME, 677 cases).

Full suite: not run since `36c52358`.
