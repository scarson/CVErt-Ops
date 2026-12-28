# Plan for the Vitest runtime and shared test support

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md`

## What was built

The implementation plan for the audit campaign's two web PRs: how the specs run (PR 1), then shared fixtures and helpers, teardown repairs and stronger assertions (PR 2). No test or production file changed.

## Key implementation decisions

- **Six specs move to the node environment, not the seven the audit counted.** `auth-client-responses.test.ts` passes under node, but Node 24 provides `navigator.locks`, so its refresh cases would take a different path in the API client than they do under jsdom.
- **Specs keep their own fixture defaults** by wrapping the shared typed builders locally, so no test body changes when a builder is adopted.
