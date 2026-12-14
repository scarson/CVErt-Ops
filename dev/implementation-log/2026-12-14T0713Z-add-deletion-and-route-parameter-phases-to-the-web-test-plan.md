# Add deletion and route-parameter phases to the web test plan

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-web-runtime`
> **Plan:** `dev/plans/2026-12-14-vitest-runtime-and-shared-test-support.md`

## Key implementation decisions

- **Deleting `FeedStatusView.vue` and `ErrorAlert.vue` goes first,** so the later phases count cases against a suite that no longer changes under them. It needs two one-line edits beyond the four files: an `ABOUTME` line in `AdminFeedsView.vue` and a sentence in `PLAN.md` both name the component.
- **The route-parameter specs go last,** so they use the shared typed fixtures.

## Gotchas discovered

- **`InvitationView`'s watch is `immediate: true` and is its only load path.** A break test has to leave it running once, or it fails for the wrong reason.
