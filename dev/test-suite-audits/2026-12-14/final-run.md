# Test-suite audit: the full-suite run on dev at the end of the campaign

Written at 10:04 UTC on 2026-12-25 by the campaign orchestrator. This is the
run the brief asks for: the full Go suite once on `dev` with `-p 2`. It
failed in four packages. The failures are tests that depend on the host, in
code other sessions merged on 2026-12-22; fixes are assigned. A second run
follows when they have merged, and its result is added below.

## Run 1

| | |
|---|---|
| Commit | dev `e5f571a6` (detached checkout in the orchestrator's worktree) |
| Command | `go test -json -count=1 -p 2 -timeout=600s ./...` |
| Host | Windows 11, Docker Desktop, engine 29.10.1 |
| Start, end | 09:57:53 to 10:02:04 UTC on 2026-12-25 (4 min 11 s) |
| Exit code | 1 |
| Cases (top-level tests and subtests) | 10,920 run: 10,889 pass, 20 fail, 11 skip |
| Packages | 51 pass, 4 fail, 7 have no tests |
| Log | `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-25\runs\final\full-suite-e5f571a6.jsonl` |

Before the run: the email templates were checked out again with LF (the note
of PR #588), the web build that the Go tests embed was rebuilt at this commit
(`npm ci`, `npm run build`), and Docker's clock was compared with the host's
over 150 s: the VM gained about 0.13 s, under 0.1%, with about 0.1 s of
noise in the measurement. Start and done lines went to the two sessions live
on the host. One of them said a build of its own might still be finishing
during the run.

No package failed at container setup, and the Docker engine answered
throughout.

### The 20 failing cases, in three groups

| Group | Cases | Message | Assigned |
|---|---|---|---|
| Documentation command tests | `docker`: `TestDocsComposeCommands`. `internal/api`: `TestDocsAdminCommandsWork` | "`docker compose -f docker/compose.yml -f docker/compose.prod.yml \`: `--env-file .env` is missing" for eight files under `docs/deployment`; "found 5 admin commands in docs/deployment, want at least 10". Hypothesis, not yet proved: CRLF in the Markdown files on a Windows checkout breaks the tests' handling of a backslash line continuation | `api` session, between 10:02 and 10:04 UTC |
| Report schedule tests | `internal/api`: `TestPatchReport_UnchangedScheduleKeepsNextRun` (7 cases), `TestPatchReport_OverlappingDigestRun`, `TestPatchReport_ScheduleDuringDigestRun`, `TestPatchReport_Schedule` (3 cases) | "next_run_at = 2026-12-25T03:59:01-06:00, want it unchanged (2026-12-25T09:59:01Z)": the instants are equal and the API answered with the host's local offset. Either the tests compare strings where they should compare instants, or the API's answer depends on the server's time zone | `api` session, between 10:02 and 10:04 UTC; it reports which before changing production code |
| Feed archive removal tests | `internal/feed`: `TestArchivePager_RemovesDownloadedArchive` (3 cases). `internal/feed/mitre`: `TestClose_RemovesArchiveMidWalk`, `TestFetch_RemovesArchiveAfterLastPage`, `TestFetch_RemovesArchiveWhenJobContextEnds` | "archive file still open: Stat error = GetFileType ...: The handle is invalid"; "archive ... still held after Close". Either the tests probe a closed file in a way that only works on Linux, or the code leaves the archive open and Linux hides it | `store-data` session, between 10:02 and 10:04 UTC; it reports which |

CI on Linux was green for the same commit, so none of the three shows there.

### The 11 skipped cases

- Three EPSS stubs that always skip (`TestApply_TODO`,
  `TestApply_ShortCircuitSameDay_TODO`, `TestApply_InvalidGzip_TODO`): with
  Sam, `DECISIONS.md`, top section.
- One live test that needs the network on purpose
  (`TestLive_PresetsAgainstVendors`).
- `internal/api`: `TestCheckIntegration_TargetedPatches/Mixed_snapshot`, the
  known skip since wave 5.
- Six that skip on this host: `cmd/cvert-ops` `TestServe_WaitsForRunningJob`,
  `TestWorker_SecondSignalStopsAtOnce`, `TestWorker_StopsWithinShutdownTimeout`;
  `cmd/cvert` two subtests of `TestMCPStdioProcess` (termination signal,
  broken pipe); `internal/feed` `TestDownloadToTemp_LeavesNoFileBehind`. Not
  read one by one; the `store-data` session was asked to read the last one's
  reason with the archive tests.

### Package times, the ten longest (seconds, from the package result lines)

| Package | Time | Result |
|---|---|---|
| `internal/api` | 72.8 | fail |
| `internal/testutil` | 42.6 | pass |
| `cmd/cvert` | 32.1 | pass |
| `internal/alert` | 31.3 | pass |
| `internal/store` | 30.7 | pass |
| `internal/merge` | 20.9 | pass |
| `internal/ingest` | 15.1 | pass |
| `internal/doctor` | 14.8 | pass |
| `internal/secure` | 13.7 | pass |
| `cmd/cvert-ops` | 12.4 | pass |

These are single readings on a shared host with two packages running at a
time. `cmd/cvert` at 32 s is new since the baseline: it holds
`TestMCPStdioProcess`, which builds the `cvert` binary, and the database test
`TestCommandsAgainstARealServer`. Its cost has not been broken down.

Not done here: a comparison of every package's time and case count with the
baseline of 2026-12-14. `baseline-timings.md` and `wave-5-timings.md` in this
directory hold the earlier numbers.

## Run 2

Not run yet. It follows the merge of the fixes for the three groups above.

Full suite: failed at `e5f571a6` (20 cases in 4 packages, all host-dependent); last passing full run at `36c52358`.
