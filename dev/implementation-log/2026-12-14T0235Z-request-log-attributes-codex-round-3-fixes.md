# Request log attributes: fixes for codex round 3

Codex round 3 approved PR #314 (request-context log attributes) at `4b6c8e91` with two minor findings and one
nit. #314 was merged into `dev` at `e09d259a`, and this branch fixes all three.

## What was built

| Finding | Fix |
|---|---|
| Minor: slog's text and JSON handlers drop a nil or zero `*slog.Source` attribute, but `written` counted it as written. `slog.Any("user_id", &slog.Source{})` reserved `user_id`, the output handler dropped it, and the context's `user_id` was lost. A group holding only such a source also reached the output handler and triggered Go 1.27's JSON separator fault | `written` drops a nil or zero `*slog.Source` after resolving, as `appendAttr` in Go 1.27.5's `log/slog/handler.go` does. The round-2 entry's claim that `written` followed slog's rules exactly missed this rule |
| Minor: context attributes were checked by their outer key only, so `Enrich(ctx, "", slog.GroupValue(slog.String("user_id", ...)))` and a record `user_id` wrote `user_id` twice | `Handle` passes each context attribute through `written` and the new `untaken`, which compares the top-level keys slog would write with those already taken, and then records the added keys. A group with an empty key that partly clashes loses only its clashing members and keeps the rest, because slog writes each member as a separate top-level key |
| Nit: the round-2 entry said all five callers of `pendingSessionUser` take its returned context | Corrected in that entry: there are six call sites, and two discard the context for stated reasons |

## Key decisions

- **Between context attributes, the one Enrich added last wins.** Two context attributes can write one key
  (a plain `user_id` and an inline group that also holds `user_id`). `Handle` checks them newest first, as
  `Enrich` replaces a repeated key with its newest value, and adds the survivors in their original order so
  log lines keep the order middleware added them.
- **The record's own and the logger's keys share one map.** `h.keys` (from `With`) is copied into the map of
  taken keys before the record's attributes are added, so one check covers both.
- A record or logger that repeats a key itself still writes it twice: that is the caller's choice, and the
  handler only keeps the context from adding a duplicate.

## Quality checks

- New tests failed first: `TestHandler_EmptySourceDoesNotHideContextAttribute` (it also showed the separator
  fault: `"msg":"message""status":200`), `TestHandler_InlineContextGroupSkipsTakenKeys`,
  `TestHandler_ContextKeyWrittenOnce`.
- `go test ./internal/log/ -race -count=1`: 15 tests pass.
