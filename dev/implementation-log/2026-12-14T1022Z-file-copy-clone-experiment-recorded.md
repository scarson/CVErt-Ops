# FILE_COPY clone experiment recorded, not adopted

**Date:** 2026-12-14
**Branch:** `claude/test-audit-file-copy-record`
**Context:** test-suite audit of 2026-12-14, infra area, D8 unit 5 (finding INFRA-29).

## What happened

The experiment compared `STRATEGY FILE_COPY` against the default `WAL_LOG` for `cloneDB`'s `CREATE DATABASE`.

- **Runs.** Two interleaved sets of four whole-package runs, approved by the orchestrator as an exception: `internal/store` and `internal/api`. An uncommitted switch chose the strategy and logged each clone's duration, and was removed after each set.
- **`internal/store`.** 14.5% faster with FILE_COPY.
- **`internal/api`.** No change, with a slower clone median.
- **Review.** Astra's read-only review against the PostgreSQL 18 source found no correctness blocker. It expected the gain to depend on how many clones overlap, and to be about neutral on 4-vCPU CI.
- **Decision.** The orchestrator decided not to adopt FILE_COPY, and the planned `internal/alert` set was stopped after its first run.

## What changed

- `dev/test-suite-audits/2026-12-14/inventory-db-lifecycle.md` section 4 gains "Whole-package `STRATEGY FILE_COPY` experiment", which holds both tables, the method and Astra's analysis.
- The INFRA-29 row says the strategy was measured and not adopted.
- `inventory-internal-testutil.md` section 8 marks unit 5 the same way.
- No code changed.
