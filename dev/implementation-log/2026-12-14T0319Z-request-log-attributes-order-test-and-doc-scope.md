# Request log attributes: order tests and exact doc scope

Codex approved PR #318 (one value per key inside an inline context group) in round 1 with three nits. #318
was merged into `dev` at `4d9428f3`. This branch fixes all three.

## What was built

| Nit | Fix |
|---|---|
| Nothing tested the order of the inline-group members `claim` keeps; removing `slices.Reverse(members)` passed every test | `TestHandler_InlineContextGroupRepeatedKeyWrittenOnce` checks that `user_id` comes before `org_id` in the raw output. The outer `slices.Reverse(added)` in `Handle` had the same gap, so `TestHandler_AddsContextAttributes` checks that `request_id` comes before `user_id` |
| `NewHandler`'s doc still said "the keys checked are the keys written", but a `*slog.Source` under an empty key counts as `""` and clashes with another `""` context attribute, although the JSON handler writes the Source's fields under other keys | The doc states that clash, and says the attribute keys checked match those written apart from the listed exceptions |
| PLAN.md §19.1 listed only the built-in keys as unchecked | It lists all three kinds of unchecked key and points to `NewHandler`'s doc comment for the exact rule |

## Quality checks

- Break test: with either `slices.Reverse` call removed, its test fails (`TestHandler_AddsContextAttributes`,
  `TestHandler_InlineContextGroupRepeatedKeyWrittenOnce`). The source was restored with `git checkout`.
- `go test ./internal/log/ -race -count=1` passes (16 tests), and `golangci-lint run --allow-parallel-runners
  ./internal/log/...` is clean.
