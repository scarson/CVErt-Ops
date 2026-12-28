# Share the spec component stubs and DOM helpers

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-support`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md` (Phase 2)

## What was built

| Module | Replaces |
|---|---|
| `web/src/__tests__/stubs.ts` | the `RouterLink` stub copied into 23 specs and the `MfaEnrollment` stub copied into 2 |
| `web/src/__tests__/dom.ts` | the teleported-dialog helpers copied into 9 specs |

`LoginView.test.ts` declares its sign-in step stubs once instead of twice.

## Key implementation decisions

- **Each spec keeps its own `vi.mock` calls.** Only the stub object is shared, imported inside the spec's async mock factory, because route state and spies differ per file.
- **`clickTestId`, `setInputValue` and `getInput` throw on a missing element.** The copies clicked nothing and passed.
- **No Vitest setup file.** Helpers are imported where they are used.

## Quality checks

- **The 39 affected specs:** 578 of 578, no Vue warnings.
- **`npm run type-check`, `npm run lint`:** clean.
