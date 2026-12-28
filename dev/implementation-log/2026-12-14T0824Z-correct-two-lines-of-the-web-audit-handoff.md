# Correct two lines of the web audit handoff

`docs/handoffs/2026-12-14-test-audit-web-handoff.md` said the two dialogs carry
copies of the validation-message lines and that no CI runs on PRs to `dev`.
Both changed after it was written: the lines are `problemMessage` in
`web/src/lib/api/problems.ts`, and PR #355 added CI on PRs to `dev`.

Docs only; no tests run for this commit.
