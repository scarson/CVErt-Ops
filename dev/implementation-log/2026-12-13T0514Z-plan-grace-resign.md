# PLAN.md §7.1: the grace path re-signs the replacement

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Follows:** `2026-12-13T0513Z-grace-refresh-resigns-replacement.md` (the grace refresh re-signs the replacement token instead of consuming it)

## What changed

PLAN.md §7.1 case 2 now says the grace path issues a new access token and re-signs a refresh JWT for the replacement (its stored `jti`, `expires_at` and `token_version`), writes no row and does not consume the replacement.

The grace-period rationale gains a paragraph on why, decided by Sam on 2026-12-12. All tabs of one browser share one cookie jar, and the last `Set-Cookie` processed wins. A grace path that consumed B and issued C could leave the jar holding B, already consumed. The next refresh, about 15 minutes later, would then take the theft branch and end every session. With the re-sign, every response of a multi-tab refresh sets a cookie for B.

The paragraph on reuse inside the window with no usable replacement keeps the decision and its reasons. Its examples changed: the three-tab case no longer reaches it, because every tab now gets B. The cases that still do are a refresh racing a logout, and a tab presenting A after another tab has already refreshed again with B within 60 seconds.

No code changed in this commit.
