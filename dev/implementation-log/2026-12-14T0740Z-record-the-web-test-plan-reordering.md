# Record the web test plan reordering

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md`

## Key implementation decisions

- **Phase 2 starts before Phase 1 merges.** Phase 1 waits for the component deletion to merge before its full-suite timings, and Phase 2 shares no spec or config file with either.
