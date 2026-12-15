# CLI rules commands: rules list, rules validate, rules dry-run

> **Date:** 2026-12-15
> **Commits:** `0d21b629`..`b81a32dc` on `feat/cli-rules`
> **Brief:** `docs/handoffs/2026-12-14-agent-access/cli-rules-commands-brief.md` (the CLI half of the rule tools and commands row: list, validate and both dry-run forms on the wrapper's checked rule operations)

## What was built

| Feature | Files | Description |
|---|---|---|
| `rules list` | `cmd/cvert/rules.go` | `--cursor`, `--limit` 1 to 20, `--all`, `--status` validated and given once, kept on every page; table of ID, name, status, logic and the raw conditions array's length |
| `rules validate` | `cmd/cvert/rules.go` | Input bounded at 1 MiB (one byte more refuses it), strict JSON object checked with `jsontext.Value.IsValid`, sent byte for byte; `valid: false` exits 10 after printing |
| `rules dry-run` | `cmd/cvert/rules.go` | Saved rule by UUID or unsaved rule from `--file`; `--lookback-days` in base 10, given once; for a file, one `lookback_days` member inserted before the closing brace, refused beside the file's own member (found by decoded top-level name) or past 1 MiB; a note per partial flag |
| Exit codes | `cmd/cvert/exit.go` | 503 `dry_run_busy` on the two dry-runs exits 6; every other busy or time-limit combination stays 7 |
| Real-server subtest | `cmd/cvert/server_test.go` | The fixture gets an alert evaluator with a captured logger; five rule commands within the ten-token burst |
| Documentation | `docs/client.md` | The commands, the strict input, what validation leaves to the dry-run, partial flags, exits, retries and pacing |

## Key implementation decisions

- **Notes that point at the output are delivery notes** — the "rule is not valid" line and the two partial notes go through `noteIfDelivered` with an empty fallback, so withheld output drops them. Notes that do not depend on delivery stay on stderr: with `--output table`, the JSON fallback note, and a note on an unfamiliar value. In the default JSON output of a validation that holds the key, only the withholding message is left, as `assertWithheld` expects.
- **Strictness decided by `IsValid`, the message by a decoder** — `jsonFault` reruns a `jsontext.Decoder` only to describe the fault; the decision stays the brief's `IsValid` under default options.
- **The look-back flag is parsed once, written as an integer** — `strconv.ParseInt(v, 10, 64)` then `strconv.AppendInt`, so `030` sends `30`; a file's own value is never parsed by the CLI (the wrapper derives the expected look-back from the final body).

## Gotchas discovered

- **The generated client orders query parameters as declared** — `status` comes before `limit` (`status=active&limit=5`), not sorted.
- **`%q` is not JSON** — a Go-quoted string holding a control character writes `\x1b`, which is invalid JSON; test fixtures that need an escape build it with `string(rune(92)) + "u" + hex`, which also keeps a backslash-u sequence out of text the Write tool would decode.

## Quality checks

- **golangci-lint (`./cmd/cvert/...`):** 0 issues
- **Tests:** `TestRulesCommands`, `TestExitCodeForError`, `TestExitCodesAreListedInHelp` pass with `-race`; `TestCommandsAgainstARealServer/rules` passes; `TestCLILinksNoServerPackage` passes. `openapi.json` and `go.mod` unchanged.
