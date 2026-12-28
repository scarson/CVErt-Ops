You are reviewing six implementation plans for CVErt Ops (Go 1.27, PostgreSQL, sqlc + squirrel, huma + chi, Vue 3), in the repository at the current directory. Do not edit, create or delete any file in the repository. You may read code and run read-only commands (git, grep, go doc). Do not run tests, builds or docker.

The plans (read all six):
- dev/plans/2026-12-10-kev-first-class-fields-plan.md
- dev/plans/2026-12-10-version-check-exploitation-tiers-plan.md
- dev/plans/2026-12-10-dry-run-lookback-plan.md
- dev/plans/2026-12-10-distribution-fix-status-plan.md
- dev/plans/2026-12-10-scoped-api-keys-plan.md
- dev/plans/2026-12-10-slack-webhook-format-plan.md

Each plan will be executed by a separate agent session that dispatches one subagent per task, test-first, and opens a pull request to the `dev` branch. Three run at a time.

Review depth: a focused review, not an exhaustive one. Report only problems that would make an executing agent build the wrong thing, fail, or ship a defect:
1. Statements about the existing code that are wrong (file names, functions, behaviour). Check the important ones against the code.
2. Ambiguities an executing agent could reasonably read two ways, where the two readings lead to different code.
3. Correctness or security gaps in the design (tenant isolation, auth bypass, injection, alert-dedup or material_hash effects, fail-open behaviour, transactions held during HTTP calls).
4. Conflicts between plans (same files, migration numbers, ordering dependencies) that the plans do not handle.
5. Requirements in PLAN.md or CLAUDE.md that a plan contradicts.

Do not report style, wording, or preferences. At most 6 findings per plan; fewer is fine. If a plan is fine, say so in one line.

End your answer with this exact structure:

## Findings

### <plan file name>
- [blocking|should-fix] <one-paragraph finding, with file:line evidence where relevant, and the change you recommend to the plan>

(repeat per plan)

## Cross-plan
- ...
