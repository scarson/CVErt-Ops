# Test-suite audit: the full-suite run on dev at the end of the campaign

Written at 10:04 UTC on 2026-12-25 by the campaign orchestrator. This is the
run the brief asks for: the full Go suite once on `dev` with `-p 2`. It
failed in four packages. The failures are tests that depend on the host, in
code other sessions merged on 2026-12-22. A second run, after the fixes
merged, passed at 10:39 UTC the same day; it is under "Run 2" below.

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

Added at 10:40 UTC on 2026-12-25. **The run passed.**

| | |
|---|---|
| Commit | dev `8cc57416` (detached checkout in the orchestrator's worktree) |
| Command | `go test -json -count=1 -p 2 -timeout=600s ./...` |
| Start, end | 10:35:56 to 10:39:28 UTC on 2026-12-25 (3 min 32 s) |
| Exit code | 0 |
| Cases | 10,958 run: 10,947 pass, 0 fail, 11 skip |
| Packages | 51 pass, 0 fail, 7 have no tests |
| Log | `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-25\runs\final\full-suite-8cc57416.jsonl` |

Same worktree, templates and web build as run 1 (the web app did not change
between the two commits). Docker's clock was not measured again; it read
under 0.1% fast 40 minutes earlier. Start and done lines went to the same two
sessions, and both said they would hold heavy runs.

What merged between the runs and fixed the three groups:

| PR | Merged (UTC) | Commit | Fixes |
|---|---|---|---|
| #601 | 10:16:52 | `be62c671` | Feed archive removal tests: the closed-file probe uses `Seek`, which reports `os.ErrClosed` on every system. A test fault; six breaks that leak the archive turn the tests red on this host |
| #602 | 10:20:27 | `bc7eaebc` | Documentation command tests: CRLF is turned into LF where the tests read the Markdown files. Also `TestAuditAPI_Filters/DateRange`, which passed on an unchecked 400 when the process zone is ahead of UTC |
| #604 | 10:35:21 | `8cc57416` | Report schedule tests: a product defect. API timestamps carried the server process's local offset. The connection pool now scans `timestamptz` into UTC (decision D20). `internal/api`'s tests run in a fixed UTC+9 process zone from now on |

Three pull requests from other sessions also merged between the runs: #580
(package watchlist items looked up by hash), #594 (retention of alert rule
runs) and #593 (documentation).

Case comparison with run 1 by name (`test-targeted diff-cases`): 0 removed,
38 added, 20 changed status, all 20 from fail to pass and all 20 the cases
that failed in run 1. The 38 added cases are the new tests of #604, #580 and
#594; they were not counted per pull request. The 11 skipped cases are the
same 11 as in run 1.

Package times, the ten longest (seconds): `internal/api` 68.2,
`internal/store` 31.5, `internal/testutil` 30.0, `cmd/cvert` 28.5,
`internal/alert` 25.5, `cmd/cvert-ops` 21.1, `internal/merge` 19.0,
`internal/ingest` 14.5, `internal/doctor` 14.4, `internal/secure` 12.6.

Not done: a comparison of every package's time and case count with the
baseline of 2026-12-14, and a breakdown of `cmd/cvert`'s cost.

Full suite: passed at `8cc57416` (10,947 of 10,958 cases pass, 11 skip, on the Windows host with `-p 2`).
