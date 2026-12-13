# PLAN.md §7.1: grace re-sign trade-offs

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Follows:** `2026-12-13T0514Z-plan-grace-resign.md` (PLAN.md §7.1 describes the grace path re-signing the replacement)

## What changed

Two commits edit PLAN.md §7.1, after the spec review and the code-quality review of the grace re-sign.

- **The "no usable replacement" list.** It now includes a replacement whose `token_version` no longer matches the user's, as after logout-all or a password change. `refreshGrace` already answered 401 in that case, and `TestRefreshGraceWindow_VersionMismatch` covers it.
- **Accepted race: consumed replacement.** A grace response naming B can reach the browser after the response that consumed B into C. The jar then holds a used B.
- **Accepted race: logout.** A logout in another tab can land in the same gap. If the browser processes the grace response naming B after logout cleared the cookies, the session reappears with B, already used.
- **Weaker theft detection.** When the grace path issued a new token, the first holder was left with a consumed token. Its next refresh, a whole access-token lifetime later, always took the theft branch. With the re-sign, both holders share the newest token. Detection needs one round in which they refresh more than 60 seconds apart, so a thief who refreshes within 60 seconds of the real user in every round is not detected. PLAN.md states this as the cost of preventing the delayed spurious logouts. Sam approved the re-sign, but this consequence has not been put to him explicitly; it is raised in the PR description.

## Not changed

`TestRefreshGraceWindow` is now redundant with `TestRefreshGraceWindow_ResignsReplacement`, which asserts everything it does and more. It stays, because CLAUDE.md requires Sam's approval before a test is removed.

No code changed.
