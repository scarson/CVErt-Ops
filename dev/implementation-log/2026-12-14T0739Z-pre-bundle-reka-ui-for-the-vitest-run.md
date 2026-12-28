# Pre-bundle reka-ui for the Vitest run

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 1)

## What was built

`web/vitest.config.ts` pre-bundles `reka-ui` (`test.deps.optimizer.client`), so each worker loads one file instead of the package's index of every primitive.

## Key implementation decisions

- **Screened on the ten dialog and select specs before any full run,** against thresholds fixed in advance. `WALL` 8.03 and 8.60 s without it, 5.74 and 6.10 s with a warm cache, 8.15 s with a cold one. Summed import time about halved.
- **The full-suite runs still decide whether it stays.**

## Gotchas discovered

- **`include` alone does nothing:** the optimizer needs `enabled: true`.
- **A cold cache pre-bundles even for a run that selects only a node spec** (measured at 0.2 s).

## Quality checks

- **The screen set:** 166 of 166 in every arm, no new warnings.
