# Fix status per distribution release documented

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 3, the documentation task)

## What was built

| Change | File | Description |
|---|---|---|
| Table list | `PLAN.md` §4.2 | `cve_fix_first_seen` among the global tables. |
| Schema | `PLAN.md` Appendix A.2, A.4 and the migration count | A `cve_fix_first_seen` entry, taken from `migrations/000069_cve_fix_first_seen.up.sql`: key `(cve_id, fix_key)`, `fix_key` the stored digest of ecosystem, folded package name and fixed version, nullable `first_seen_at` (NULL: present before tracking began), deferred cascading foreign key, no RLS, grants, the merge's insert-once rule, the late-binding move and the partial-move re-dating. Appendix A names 69 migrations, latest 000069. |
| Endpoint | `PLAN.md` Appendix B, §7.1 "Route scope" | `GET /api/v1/cves/{cve_id}/fix-status` beside `/sources`. Appendix B records no scope per route, so the watch-key allowance went into the §7.1 allow-list, which lists every route a watch key may call (`internal/api/key_scope.go` allows it). |
| Fix-status view | `PLAN.md` §9.4 (new), §20.2 | What the view shows per release, the statuses and release order, per-source package entries (OSV binary, Red Hat source), the `fixed_at` order (distribution advisory or Red Hat `release_date`, then first seen, then unknown; a tracker record's date never counts), `days_unfixed`, `lists_fixes_only`, tracker records read with the CVE, re-dating on a partial advisory move, the one-snapshot read and the edge cases. §20.2 lists the section on the CVE detail page. |
| Plan example | `dev/plans/2026-12-10-distribution-fix-status-plan.md` | The example's `cve_status` is `PUBLISHED`, with a note that the endpoint passes `cves.status` through in the feed's case. |
| Red Hat proposal | `dev/plans/2026-11-13-redhat-unfixed-package-states-proposal.md` | One sentence: Red Hat package states are displayed in the fix-status view, without changing version check verdicts. |
| Transaction helpers | `dev/implementation-pitfalls.md` DB-17 | `withBypassTx` sets `app.bypass_rls = 'on'` (it was listed as setting nothing). The `readTx` row, a helper that does not exist, is replaced by `queryDSLRows` (`internal/store/dsl_executor.go`): read-only, `dsl.RuleQuerySettings`, bypass only for a rule with watchlist conditions, used by `ExecuteDSLQuery` for saved search execution and AI natural-language search. `withOrgSnapshotTx` added (sets `app.org_id` and `jit = off`, read-only REPEATABLE READ, used by `ReadCheckCandidates`). The review checklist names the same helpers. |

## Key decisions

- **§9.4, not §8.** The view answers a package question beside the version check in §9.2, and §8 covers search.
- **The `readTx` row's example was wrong as well as its name.** The alert rule dry-run does not use `queryDSLRows`: `Evaluator.DryRun` (`internal/alert/evaluator.go`) runs its candidate query in the evaluator's own `bypassTx`, which sets `app.bypass_rls = 'on'`. The new row's example names the actual callers of `queryDSLRows`.

## Gotchas discovered

- **AUTH-12 in `dev/implementation-pitfalls.md` disagrees with the code.** It says the dry-run path must use a read-only `readTx` that never sets `bypass_rls`, and shows a `readTx` on the evaluator. No such helper exists, and `dryRunHandler` (`internal/api/alert_rules.go`) calls `Evaluator.DryRun`, whose `bypassTx` sets `app.bypass_rls = 'on'` from an HTTP handler. The rule is first read org-scoped with the caller's org ID, so this is not shown to be a cross-tenant read, but it is the pattern AUTH-12 forbids. Left unchanged and reported to the coordinator: it is a security question, not a documentation fix.
- **`cve_vendor_enrichment` is not described in `PLAN.md`** (§4.2 and Appendix A do not name it). §9.4 names it as where the Red Hat data is stored; the table itself is still undocumented there.

## Quality checks

Documentation only; no tests run for it.
