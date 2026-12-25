# Archive tests ask Seek, not Stat, whether a file is closed

**Goal:** four tests stop failing on Windows: `TestArchivePager_RemovesDownloadedArchive` (`internal/feed/archive_test.go`) and `TestFetch_RemovesArchiveAfterLastPage`, `TestClose_RemovesArchiveMidWalk` and `TestFetch_RemovesArchiveWhenJobContextEnds` (`internal/feed/mitre/walk_test.go`). The campaign's final full-suite run found them on dev `e5f571a6`. CI on Linux was green.

**Architecture:** test-only change. The two places that ask whether an archive file is closed call `Seek(0, io.SeekCurrent)`, which moves nothing, instead of `Stat`. The only production edit is to a comment.

**Tech Stack:** Go 1.27.5, `os`, `internal/feed`.

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.


## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-25 — 1 round (Astra turn 034, plan and diff together): root cause confirmed, no uncovered leak, two documentation nits applied
**Overall:** 1/1 phases shipped.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — portable closed-file probe | ✅ Shipped | `e39e50b6`, `a131b2c1` (comments) | PR to follow |

### Deviations
- _None yet._

### Discoveries
- Two comments said the ingest handler does not close adapters (`internal/feed/mitre/adapter.go`, `internal/feed/mitre/walk_test.go`). It does (`internal/ingest/handler.go:138-147`). Corrected here.

## Root cause

The tests' probe works on Linux and fails on Windows. The production code closes and removes the archive on both systems.

- The probe expected `f.Stat()` on a closed file to return `os.ErrClosed`. On Unix, `File.Stat` first takes a reference to the descriptor, which fails on a closed file (`os/stat_unix.go:15-26`). On Windows it passes the raw handle to the system (`os/stat_windows.go`, `File.Stat` and `statHandle`), so a closed file gives `GetFileType ...: The handle is invalid`, which is not `os.ErrClosed`.
- A temporary test on this host, not committed, showed it directly. After `Close`, `Stat` returned the invalid-handle error and `Seek` returned `file already closed`, which is `os.ErrClosed`.
- The production code is not at fault. In `TestArchivePager_RemovesDownloadedArchive`, the second check, that the file is gone from disk, never failed. Windows also refused to remove an open file in the temporary test, so a file that is gone was closed first.

`Seek` checks for a closed file first on both systems, with a lock on Windows and a descriptor reference on Linux (`internal/poll/fd_windows.go:1192`, `internal/poll/fd_unixjs.go:73`). That also makes it safe in `TestFetch_RemovesArchiveWhenJobContextEnds`, where another goroutine closes the file while the test polls.

**The skipped test hides nothing of this kind.** `TestDownloadToTemp_LeavesNoFileBehind` is skipped on Windows because it checks a stronger property: that a file still in use has no directory entry, so that a killed process leaves nothing on disk. Windows does not remove an open file, so the property cannot hold there. The comment on `TempFile` (`internal/feed/util.go:287-290`) says so, and says that a killed process leaves the file behind on Windows. The normal exit paths on Windows are covered by `TestTempFile_CloseRemovesFileStillOnDisk`, which is not skipped, and by the four tests above. The product ships as a Linux container.

## Phase 1 — portable closed-file probe

**Execution Status:** ✅ SHIPPED at `e39e50b6` and `a131b2c1` (comments) on 2026-12-25 (PR to dev to follow; merge SHA recorded after merge)

1. In `requireGone` (`archive_test.go`) and `archiveFileGone` (`mitre/walk_test.go`), replace `Stat` on the open file with `Seek(0, io.SeekCurrent)`. The checks of the path on disk stay. A search found no other test that uses the old probe.
2. Evidence, on this Windows host: the case set, where only the failing cases change, to pass; `-race -count 3`; lint; and these breaks in the production code, each of which must fail the tests that cover it:

| Break | Tests that must fail |
|---|---|
| `TempFile.Close` does not close the file | all four |
| `TempFile.Close` closes it but leaves it on disk | all four |
| `ArchivePager.Close` forgets the file | `TestArchivePager_RemovesDownloadedArchive` |
| `ArchivePager.Page` keeps the archive after the last page | its "pass ends" subtest |
| the MITRE adapter forgets its archive | the three MITRE tests |
| the MITRE adapter ignores the end of the job context | `TestFetch_RemovesArchiveWhenJobContextEnds` |

CI job: "Test: Other".
