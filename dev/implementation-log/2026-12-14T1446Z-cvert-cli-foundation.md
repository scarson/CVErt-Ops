# cvert CLI foundation

> **Date:** 2026-12-14
> **Commits:** `8422dbdc`..`1662ef65` on `feat/cvert-cli`
> **Plan:** `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (section 5, the "CLI foundation" row); design `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` (sections 5, 6, 8, 9); brief `docs/handoffs/2026-12-14-agent-access/cli-foundation-brief.md`

## What was built

| Feature | Files | Description |
|---|---|---|
| Binary, run and secrecy | `cmd/cvert/main.go`, `config.go`, `version.go` | `run(args, env, stdin, stdout, stderr) int` runs the whole command; both streams are buffered and any text holding the configured key is withheld (exit 1, fixed message). Configuration from `CVERT_URL`/`--url`, exactly one of `CVERT_API_KEY`/`CVERT_API_KEY_FILE`, `CVERT_CA_FILE`; constructor failures exit 2. `--version` and `User-Agent: cvert/<version>` from a linker flag or the build information. |
| Exit codes | `cmd/cvert/exit.go` | Every code of design section 5.4 in one table, shown by `--help`; `exitCodeFor` classifies the top-level error by its own type and a problem's status and type. |
| whoami and cves | `cmd/cvert/whoami.go`, `cves.go`, `pager.go`, `report.go` | Raw server bytes for JSON output, tables with control characters replaced, errors as one `cvert:` line plus the problem's typed fields. `--all` pager reusable by later list commands. |
| check | `cmd/cvert/check.go`, `checkinput.go` | Purl and strictly decoded JSON input, `--epss-threshold`, `--fail-on`, `input_coverage`, structured causes for unanswered items, a table row for every item. |
| Limiter clock | `internal/api/server.go` | `ServerDeps.OrgRateLimitClock`, nil meaning the real clock. |
| Boundary, image, CI | `.golangci.yml` (`cli-boundary`), `docker/Dockerfile`, `.github/workflows/ci.yml` | depguard on non-test files; `/cvert` in the image; `go build ./cmd/cvert` before the frontend in the build job. |
| Docs | `docs/client.md`, `CLAUDE.md`, `README.md` | Installation, configuration, commands, output, check, exit codes, retries. |

## Key implementation decisions

- **The key guard compares only a well-formed key** — a malformed value is never sent and the constructor refuses it with a fixed message; comparing a short malformed value would withhold unrelated output. Well-formedness is decided by the wrapper's own check (`apiclient.NewInProcess` with the key), not a copy of it.
- **Commands report their own failure and return an exit-code error** — any other error out of cobra is its own usage error (unknown command or flag, argument count) and exits 2.
- **`--all` prints nothing to stdout when the first page fails** — only a part-way failure prints the envelope of what was gathered.
- **Check rows of the exit table** are in `checkExitCode`: a stopping `*DecodeError` is 1, any other stopping error its own code, unanswered items 9, then `--fail-on`.
- **The database test ingests two golden records with `MustIngest`** (`GoldenAdvisory("osv", "DRUPAL-CORE-2018-002")` and `GoldenPatch("kev", "CVE-2018-7600")`) on `NewTestDB`, instead of `NewCorpusDB`: real feed data for every assertion, without a full corpus seed in a new test binary.
- **503 `check_busy` exits 6 only on the check operation; `dry_run_busy` is not mapped** — no command of this build calls a dry-run.

## Gotchas discovered

- **cobra reads `os.Args` when `SetArgs` gets a nil slice** — `execute` always passes a non-nil copy.
- **The database test cannot fail first** — every behaviour it covers was built test-first against scripted servers, so its first run passed.

## Quality checks

- **go build ./cmd/cvert:** passes with `web/dist` moved away.
- **golangci-lint run --allow-parallel-runners ./cmd/cvert/...:** 0 issues; a probe import of `internal/config` in a non-test file is refused by `cli-boundary`.
- **Tests:** the 42 database-free tests of `cmd/cvert` in one named invocation, no container; `TestCommandsAgainstARealServer` (5.3 s, 12 subtests); `TestServerDepsOrgRateLimitClockHoldsTheBucket` in `internal/api`. Full suite not run.
