# Cover the two route-parameter watches with a real router

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-routes`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 3)

## What was built

| Spec | Covers |
|---|---|
| `CveDetailView.routing.test.ts` | navigating from one CVE to another refetches and shows the new one |
| `InvitationView.routing.test.ts` | navigating from one invitation to another reloads and shows the new one |

Both mount the app's routes through `RouterView`, so the parameter change reuses the component. The older specs mock `useRoute` with a plain object, under which the watches can never fire.

## Key implementation decisions

- **Each asserts the component instance is the same after navigating** (`vm.$`), so a remount cannot satisfy it.
