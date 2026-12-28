# Run six DOM-free specs in the node environment

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 1)

## What was built

`usePagination`, `dates`, `feedLogStatus`, `password`, `utils` and `problems` specs carry `// @vitest-environment node`, so they no longer start jsdom.

## Quality checks

- **The six specs:** 29 of 29 before and after, same case set. Vitest duration 2.97 s → 0.48 s; summed environment time 14.44 s → 2 ms.
