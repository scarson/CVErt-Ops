# Inventory: small packages of the `alert-notify` area

`internal/retention`, `internal/secure`, `internal/audit`, `internal/auth`, `internal/ai`, `internal/config`, `internal/crypto`, `internal/doctor`, `internal/log`, `internal/metrics`, `internal/tier`. Audited commit `36c52358`. Static analysis plus the baseline logs `baseline/<package-slug>.jsonl`. No test was run for this inventory. Tool names (`INV`, `TTR`, `B`) are as defined in `inventory-internal-alert.md`.

This file also holds the area's cross-package sections: the commands used for counts that are not one tool call, the area-wide findings, and the helper requests for `infra`.

## 1. Shape and time per package

Counts: `INV --summary --format md internal/<pkg>`. Cases, elapsed and window: `TTR B/internal-<pkg>.jsonl` (`summary.md`, `packages.tsv`). Log lines: `grep '"Action":"output"' B/internal-<pkg>.jsonl | grep -E 'level=(WARN|INFO|ERROR|DEBUG)|"level":"(WARN|INFO|ERROR)| (INFO|WARN|ERROR) ' | wc -l`.

| Package | Tests | Cases | Parallel | Serial | `NewTestDB` | `Setenv` | Sleep | Elapsed s | Window s | Log lines in output |
|---|---|---|---|---|---|---|---|---|---|---|
| `internal/retention` | 14 | 14 | 14 | 0 | 14 | 0 | 0 | 5.61 | 4.94 | 64 (2 tests) |
| `internal/secure` | 20 | 20 | 7 | 13 | 5 | 0 | 1 | 6.45 | 5.46 | 1,045 (3 tests) |
| `internal/audit` | 29 | 29 | 29 | 0 | 7 | 0 | 0 | 7.85 | 6.57 | 1 |
| `internal/doctor` | 35 | 39 | 35 | 0 | 6 | 0 | 0 | 6.49 | 5.75 | 0 |
| `internal/auth` | 54 | 59 | 54 | 0 | 0 | 0 | 0 | 0.85 | 0.09 | 0 |
| `internal/ai` | 35 | 35 | 35 | 0 | 0 | 0 | 0 | 0.24 | 0.00 | 0 |
| `internal/config` | 38 | 58 | 8 | 30 | 0 | 14 | 0 | 0.58 | 0.10 | 9 (8 tests) |
| `internal/crypto` | 24 | 24 | 24 | 0 | 0 | 0 | 0 | 0.30 | 0.00 | 0 |
| `internal/log` | 16 | 16 | 16 | 0 | 0 | 0 | 0 | 0.49 | 0.00 | 0 |
| `internal/metrics` | 9 | 9 | 0 | 9 | 0 | 0 | 0 | 0.63 | 0.00 | 0 |
| `internal/tier` | 2 | 18 | 0 | 2 | 0 | 0 | 0 | 0.36 | 0.00 | 0 |

The four DB-backed packages (retention, secure, audit, doctor) each spend 4.5-6.5 s, which is their Postgres container start and template migration; every test in them waits for it, then runs in well under a second. There is no package-level time to recover in them short of not starting a container.

Serial tests:

- `internal/config` (30): 14 call `t.Setenv` because `config.Load` reads the environment through `caarlos0/env`; that is the behaviour under test. The rest have no reason. The whole package runs in 0.10 s: nothing to gain.
- `internal/secure` (13): `syslog_test.go` (8, UDP/TCP listeners on ephemeral ports) and `writer_test.go` (5, DB). No reason found. Making them parallel saves about 0.5 s.
- `internal/metrics` (9), `internal/tier` (2): pure, 0.001 s. `internal/metrics` tests read process-wide collectors, which is a reason to keep them serial.

## 2. Fakes and helpers

| Fake | Where | Note |
|---|---|---|
| LLM client | `ai.MockClient` (`internal/ai/mock.go`), production code enabled by `GEMINI_MOCK=true`, and `countingLLM` (`internal/api/ai_test.go:1082`), which embeds it and counts `GenerateStructuredQuery` calls | One fake LLM in the repository; the `api` wrapper adds a counter and otherwise returns the mock's answers. No inconsistency. `internal/ai` has no test of `MockClient` itself, which is right |
| `stubCheck` | `internal/doctor/doctor_test.go:583` | Fake health check for the runner tests |
| Syslog receivers | `internal/secure/syslog_test.go` | Real UDP/TCP listeners |

## 3. Tests that cannot fail, or pass a broken implementation

| Test | Problem |
|---|---|
| `TestWriter_NonBlocking` (`internal/audit/writer_test.go:257`) | Drops `audit_log`, logs one entry and waits; it asserts nothing. The writer's insert error is logged through `slog.Default()` and, because the log line is written after other tests started, the baseline attributes it to `TestMarshalState_NonObjectJSON`. It should pass its own logger (the `NewWriter` parameter) and assert the insert error after `Flush`. Proving that `Log` does not block needs an insert that is held on purpose (a blocking store) and a bounded-time assertion on `Log`'s return; dropping the table alone cannot show the order (Astra) |

## 4. Output hygiene

The project requires pristine test output.

| Package | Lines | Source | Fix |
|---|---|---|---|
| `internal/secure` | 1,045 | `TestSecurityEventWriter_SetSyslogRaceSafe` (990 "rate limited"), `TestEventWriter_BoundedConcurrency` (50 "at capacity"), `TestSecurityEventWriter_RateLimitsWrites` (5) | `EventWriter` logs through `slog` package functions (`internal/secure/writer.go:74,87,...`), so a test cannot give it a logger. Options: inject a logger (small production change), or `testutil.CaptureDefaultLog` (keeps them serial; they are serial today) and assert the expected warnings. Needs a decision |
| `internal/retention` | 64 | `TestRunner_AllTables`, one more; tests pass `slog.Default()` to `NewRunner`. One test provokes a database error on purpose (`runner_test.go:684-690`) | Pass a capturing logger; assert the "max runtime reached" warnings and the intended error |
| `internal/config` | 9 | `reload.go` logs through `slog` package functions | Report only; 0.1 s package, serial already |
| `internal/audit` | 1 | `TestWriter_NonBlocking` (section 3) | Own logger |
| `internal/alert` | 1 | `TestEvaluator_StoredOrRuleMixingRegexFailsClosed` (`evaluator_test.go:1958`) logs a compile error through `newTestEvaluator`'s stderr logger | Use `newLoggedEvaluator` and assert the line (folded into U-alert-seeding) |

## 5. Duplicates

Loop over rows without `t.Run`: `TestResolveLimit_TierDefault` (`internal/ai/quota_test.go:19`).

## 6. Findings

| ID | Category | Cost | Evidence | Proposed fix | Files | Risk |
|---|---|---|---|---|---|---|
| AN-13 | placement / duplicate | 9 tests | `internal/alert/postfilter_test.go` tests the generic `dsl.ApplyPostFilters`, overlapping `internal/alert/dsl/postfilter_test.go` (pairs in `inventory-internal-alert-dsl.md`, section 6) | Move the cases into one table in the dsl package; keep one `alert` test of `cveSummary.PostFilterField`. Any case left with no counterpart moves, not deleted. **Proposed deletions for Sam**: none provably identical; list the moved cases in the PR | `internal/alert/postfilter_test.go`, `internal/alert/dsl/postfilter_test.go` | Low |
| AN-50 | output hygiene | 1,045 lines | section 4 | Decision needed on logger injection in `secure.EventWriter` | `internal/secure/writer.go`, `writer_test.go` | Low |
| AN-51 | output hygiene / cannot-fail | 65 lines, 1 test with no assertion | sections 3 and 4 | Own logger in retention and audit tests; assertions in `TestWriter_NonBlocking` | `internal/retention/*_test.go`, `internal/audit/writer_test.go` | Low |
| AN-52 | performance | about 0.5 s | `internal/secure` 13 serial tests | `t.Parallel()` (only if AN-50 does not choose `CaptureDefaultLog`), except `TestEventWriter_BoundedConcurrency`, which reads `runtime.NumGoroutine()` (`writer_test.go:189-208`) and stays serial unless it is rewritten to use writer-specific evidence | `internal/secure/writer_test.go`, `syslog_test.go` | Low |
| AN-53 | sleep | 0.2 s | `internal/secure/ratelimit_test.go:116` waits 200 ms for the real eviction ticker after advancing the injected clock | `synctest.Test` to drive the ticker (Astra) | `internal/secure/ratelimit_test.go` | Low |
| AN-54 | visibility | 1 test | section 5 | `t.Run` per row | `internal/ai/quota_test.go` | Low |

## 7. Area-wide findings and requests

### Raw-SQL CVE seeding in `internal/testutil`

`testutil.SeedTestCVE` (`internal/testutil/seed.go:31`) inserts `cves` rows with raw SQL and a fabricated `material_hash` (`"hash-" + cveID`), the pattern `dev/testing-pitfalls.md` section 7 forbids. It has 125 call sites in 9 files across the repository, 9 of them in this area (`internal/notify/worker_test.go` 7, `internal/alert/kev_fields_test.go` 2). Command: `grep -rn 'SeedTestCVE(' --include='*_test.go' internal | awk -F: '{print $1}' | sort | uniq -c`. This is for the orchestrator and `infra`: either a merge-backed builder replaces it, or the exception is written down with its reason.

### Helper requests for `infra`

| ID | Helper | Replaces | Call sites in this area |
|---|---|---|---|
| H1 | A seeded corpus template: `SeedCorpus` once per test binary into a template database, and `NewSeededTestDB(t)` that clones it (as `NewTestDB` clones the migrated template). It must not call `t.Setenv` in the cloning test, so callers can be parallel | the four `SeedCorpus` callers that need the corpus (`inventory-internal-alert.md`, AN-1) | 4 in `internal/alert` (the other 5 move to targeted merges). Outside this area: `internal/api` 3, `internal/store` 3, `internal/merge` 2 (each owner decides) |
| H1a | `SeedCorpus` and `GoldenPatch("nvd")` without `t.Setenv("NVD_API_KEY")`: build the NVD adapter with a key passed in, or set the variable once per binary | the reason 11 `internal/alert` tests are serial | 11 |
| H2 | A merge-backed bulk CVE builder: N CVEs through `merge.Ingest` concurrently, with options for CVSS, status, published date and EPSS (the shape of `ingestScoredCVEs`, `internal/alert/dryrun_lookback_test.go:261`) | `bulkInsertCVEs`, `ingestScoredCVEs`, the 501-row `SeedTestCVE` loop in notify | 4 tests in `internal/alert`, 1 in `internal/notify`; possibly `SeedTestCVE` users repository-wide |
| H3 | A shared Inbucket container per test binary (like the shared Postgres container), with a per-test mailbox name | two container starts in `internal/notify/email_test.go` | 2 here; 1 in `internal/api` |

## 8. Commands used for counts that are not one tool call

Loops over table rows without `t.Run` (a heuristic: loops over `tests`, `cases`, `tt`, `rows`, `tcs`, `testCases`, `table` or a slice literal, in a top-level test that has no `t.Run` call):

```bash
for f in <package>/*_test.go; do
  awk -v F="$f" '/^func Test/{name=$2; sub(/\(.*/,"",name); start=NR; loops=0; runs=0}
    name!="" && /for _, (tt|tc|c|test|row|r|cs|cse|cas|e2e) := range (tests|cases|tt|rows|tcs|testCases|table|\[\])/{loops++}
    name!="" && /t\.Run\(/{runs++}
    /^}/{ if (name!="" && loops>0 && runs==0) print F":"start"\t"name; name="" }' "$f"
done
```

It found 28 such tests in the area: `internal/alert` 2, `internal/alert/dsl` 15, `internal/check` 7, `internal/notify` 3, `internal/ai` 1 (each listed in its package file).

Top-level elapsed per test, serial versus parallel, from the timing report and the inventory: `awk -F'\t' 'NR>1 && $2==$3 {print $2"\t"$6"\t"$8}' <TTR out>/tests.tsv`, joined on test name with the serial list of `INV --summary`.

## 9. Proposed fix units

| Unit | Findings | Files | Depends on `internal/testutil` |
|---|---|---|---|
| U-small | AN-40 (`cmd/cvert-ops`), AN-51, AN-53, AN-54 | `cmd/cvert-ops/auto_migrate_test.go`, `internal/retention/*_test.go`, `internal/audit/writer_test.go`, `internal/secure/ratelimit_test.go`, `internal/ai/quota_test.go` | No |
| U-secure-logs | AN-50, AN-52 | `internal/secure/writer.go` (if logger injection is chosen), `internal/secure/writer_test.go`, `syslog_test.go` | No; decision first. Astra recommends starting with `testutil.CaptureDefaultLog` in the already-serial writer tests |
