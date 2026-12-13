# PLAN.md §7.1: refresh branches after a lost consume

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Follows:** `2026-12-13T0423Z-refresh-handler-atomic-consume.md` (the refresh handler consumes tokens with `ConsumeRefreshToken`)

## What changed

PLAN.md §7.1 now lists every branch the refresh handler takes after it loses the consume of a token it read as unused: it reads the row again, handles a used row as case 2 (grace or theft, by age), a missing row as case 1 (401), and answers 500 with no retry when the row is still unused. The grace-window bullet now says the replacement's `token_version` must match the user's, which `refreshGrace` checks. The spec review of the handler change found both omissions. No code changed.

## Not changed (reported as a follow-up)

The spec review also found a mismatch that predates this branch: PLAN.md §7.1 checks `token_version` (case 1) before `used_at` (case 2), but the handler checks `used_at` first. A used token presented more than 60 seconds after use, after its sessions were already revoked, takes the theft branch, so it increments `token_version` again and writes another critical security event, where PLAN.md expects a plain 401. Sessions are already ended in that case, so the effect is a duplicate event and a needless version increment.
