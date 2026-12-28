# PLAN.md §7.1: refresh database reads

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Follows:** `2026-12-13T0530Z-grace-refresh-test-coverage.md` (test coverage for repeated grace refreshes, key rotation and access token claims)

PLAN.md §7.1 said refresh tokens cost "one DB lookup per refresh". That was not accurate. A successful refresh reads the presented token's row and the user. A grace refresh also reads the replacement. A normal refresh writes the consume in one transaction, and a request that loses the consume reads the row again. The sentence now lists the reads. The codex review of the grace re-sign found it, in its last round. No code changed.
