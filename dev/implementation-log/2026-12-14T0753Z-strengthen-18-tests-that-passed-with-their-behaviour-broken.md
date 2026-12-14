# Strengthen 18 tests that passed with their behaviour broken

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-support`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 2)

## What was built

Eighteen specs now assert the behaviour their title names: the CVE detail header and score cards, the two truncated descriptions and the modified date, member role badges and the failed role change, the org-access 403 case, the two title-guard branches, the replaced QR code, the Enter key and severity options, and the default score colour. No title changed.

## Key implementation decisions

- **The title-guard tests keep their real-route checks** and add a second navigation to a route with no `meta.title`, which no app route lacks.
- **Date assertions set `TZ=UTC`** before mounting, because the views format in the local zone.
- **The Enter test submits the form itself.** jsdom does no implicit submission, so the test shows Enter is not swallowed, then submits.

## Gotchas discovered

- **The fallback-title test passed with the fallback broken.** The audit had this one by reading only; it was run before the change.
- **`git checkout -- <directory>` after a break run also discards uncommitted specs** in `__tests__` directories under it. The permission check stopped one such command. Stage or commit the specs before breaking production code.

## Quality checks

- **The nine specs:** 218 of 218, no Vue warnings.
- **Breaks:** 17 rows failed together (19 failures, the other two being tests that also catch those edits), and the swallowed Enter key failed on its own.
- **`npm run type-check`, `npm run lint`:** clean.
