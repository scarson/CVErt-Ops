# Request log attributes: repeated keys in one context group, and the scope of the uniqueness rule

Codex approved PR #316 (context log handler fixes for codex round 3 on #314) in round 1 with three minor
findings and a nit. #316 was merged into `dev` at `3b78ac4f`. This branch fixes the code finding and narrows
the documentation for the other three.

## What was built

| Finding | Fix |
|---|---|
| Minor: two members of one inline context group (empty key) that write the same key were both written, because `untaken` checked every sibling against the same unchanged set of taken keys | `untaken` is now `claim`. It adds each key it keeps to the taken set as it goes, and walks a group's members last first, so the later member wins, the same rule as between context attributes. Kept members stay in their original order |
| Minor: the JSON handler writes a nonzero `*slog.Source` under an empty key as inline `function`, `file` and `line` keys, but the handler counts only `""` for it | Documented in `NewHandler`: those keys are not compared |
| Minor: context keys are not compared with the handler's own `time`, `level`, `msg` and `source` keys, or a text handler's dotted group key with a literal dotted key | Documented in `NewHandler` and narrowed in PLAN.md §19.1, which promised that no top-level key appears twice |
| Nit: `written`'s comment claimed exact equivalence with slog, but slog writes a named group whose only member resolves to an empty group as `"g":{}`, and `written` drops it | `written`'s comment describes the difference |

## Key decisions

- **The three shape findings are documented, not handled.** Handling the inline `Source` fields would need
  the wrapper to know whether the next handler writes JSON or text, because the text handler writes the Source
  as one `""` value. Reserving the built-in keys would silently drop a context attribute named `source` when
  `AddSource` is off. Middleware enriches only `request_id`, `user_id` and `org_id`, so none of these shapes
  occurs. The doc now says exactly which keys the rule covers.

## Quality checks

- New test failed first: `TestHandler_InlineContextGroupRepeatedKeyWrittenOnce` (output had
  `"user_id":"first","user_id":"second"`).
- `go test ./internal/log/ -race -count=1`: 16 tests pass. `go build ./...`, `go vet ./internal/log/` and
  `golangci-lint run --allow-parallel-runners ./internal/log/...` are clean.
