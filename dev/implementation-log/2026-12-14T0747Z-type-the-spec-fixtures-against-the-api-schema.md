# Type the spec fixtures against the API schema

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-support`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 2)

## What was built

`web/src/__tests__/fixtures.ts` holds builders typed from `web/src/lib/api/schema.d.ts` (user, org, CVE item, member, invitation, group, watchlist, watchlist item) and the `ok` / `problem` client results. The specs that copied those shapes use them.

## Key implementation decisions

- **A spec keeps its own values** in a local function over the shared builder, so no test body changes.
- **Fixtures now match the API** where they differed: member `active` and `scim_exempt`, the full `/auth/me` user, admin org rows with `member_count` and `last_activity_at` and a full PATCH answer, the login answer's `user_id` and `pending`, `registration_mode` on the provider answer, the tier-limit problem's type and message, and complete watchlists in the retry tests.
- **Left as they were:** the add-item dialog's validation problem, which the fix for that dialog changes with its own failing test, and the two tests that fake a network failure by rejecting the client method, which cover the `catch` branch.

## Quality checks

- **The 39 affected specs:** 578 of 578.
- **`npm run type-check`, `npm run lint`:** clean.
