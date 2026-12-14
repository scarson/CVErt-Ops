# Record the full-suite timings for the Vitest runtime change

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 1)

## Quality checks

| Full run | `reka-ui` pre-bundled | `WALL` | Summed import time |
|---|---|---|---|
| 1 | no | 21.87 s | 201 s |
| 2 | yes, cold cache | 17.29 s | 63 s |
| 3 | no | 25.65 s | 228 s |
| 4 | yes, warm cache | 20.19 s | 99 s |

677 of 677 in each, no Vue warnings, the same case set as before the change. Other sessions were running tests and Codex turns on the host throughout, so compare the arms with each other and not with other days. `npm run type-check` and `npm run lint` clean.
