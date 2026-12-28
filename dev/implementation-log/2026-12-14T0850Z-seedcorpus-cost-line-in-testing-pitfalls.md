# SeedCorpus cost line in testing-pitfalls

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 5 Task 5.1 (test-suite audit, infra area, corpus template unit; finding INFRA-17)

## What changed

`dev/testing-pitfalls.md` section 9 contains a bullet beginning "Speed matters". It said `SeedCorpus` "takes ~10s (Docker startup)", and both the figure and the reason were out of date. The bullet now gives these measured figures:
- About 14 s on a quiet host. About 40% of that is the MSRC and Red Hat rate-limiter waits (`inventory-seedcorpus.md` section 2).
- 17.1 and 48.0 s in one measurement run, with contention suspected (`inventory-db-lifecycle.md` section 4).

It also points a test that only needs the corpus to `testutil.NewCorpusDB(t)`, a warm serial clone measured at 0.066 s.

No other line of the file changed. Another session of the audit owns the rest of the file.

## Quality checks

This is a documentation change, so no tests ran. Every figure was checked against the inventory section it cites.
