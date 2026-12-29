# Handoff: build "versions that nobody assessed"

Date: 2026-12-29. For the agent that builds it. The design is `dev/plans/2026-12-29-unassessed-version-lines-design.md` (what the rule is, why, and what was measured). This document adds what the design does not say. Where they differ, the design counts.

## State

- **Done:** the measurement, the design, two independent reviews of it, and Sam's approval (2026-12-29).
- **Not started:** all code and tests. No migration, no failing test, nothing half-finished.
- **Branch:** `claude/unassessed-version-lines`, documents only, in the draft pull request that contains this file. Build on this branch, so that design and code land together.
- **Sam decided:**
  - A version that nobody assessed alerts like any other version that cannot be evaluated, at the measured volume.
  - Support dates from endoflife.date are left out (`dev/deferred-features.md` section 22).
  - CPE items get their own later pull request (`dev/deferred-features.md` section 23). Do not add them here.
- **Not reviewed:** the last changes to the design, made after the second review. They are the fallback for the text of the CVE record (one advisory must list all packages) and the four requirements for the recompute job. Look at these two critically before building them, and tell Sam if one does not hold.

## Order of work

Each step starts with a test that is seen to fail for the right reason, and is one or more small commits.

1. **The release line** in `internal/version`: epoch and first two numbers. Design section 4 has the cases.
2. **The sentence patterns**, in one Go file (below).
3. **Migration and merge.** Column `cve_affected_packages.unassessed_versions`. Read the text of the live rows before `collapseSources` (`internal/merge/sources.go`) keeps one description per source, and mark packages after `unionPackages`. Add the marks to `internal/merge/match_inputs.go`, left out when there are none, so that existing hashes stay equal.
4. **The verdict.** `decideAdvisory` (`internal/check/evaluate.go`) after `Combine`, and the reason in `internal/check/verdict.go`. `/check` and the watchlist paths (`eachMatch` in `internal/check/matches.go`) both call it. Both package readers must select the column: `internal/store/check.go` and `readVersionedPackageRows` in `internal/store/watchlist_versions.go`.
5. **Fixes.** `PickFix` has two callers, `evaluate.go` and `matches.go`. Both must refuse a candidate that was not assessed.
6. **The recompute job** for stored CVEs. `RebuildSearchIndex` (`internal/merge/reindex.go`) is the model for slices, locks and progress, not for what it writes: read the four requirements in the design first.
7. **The reason in every place that lists reasons.** `git grep cna_cannot_clear` finds them: `internal/api/check.go` (three enums), `internal/api/alert_events.go`, `internal/mcpserver/check.go`, `openapi.json`, the generated client, `web/src/lib/api/schema.d.ts`, `docs/agents.md`. Check `docs/client.md` and `cmd/cvert` by hand.
8. **Documents:** `PLAN.md` 5.3 and 9.2, `docs/agents.md`, `docs/client.md`, the upgrade note in `docs/deployment/upgrading.md` (stop all processes first), an implementation log entry.
9. **Measure** the cost of evaluation and digests against `main`, and compare the built rule with the design's numbers.

## The patterns that were measured

Case-insensitive, over the summary and details of an advisory, or the English description of a CVE record. They are a starting point: Go's `regexp` accepts the syntax and has no backtracking, but the length limit on the input is still needed.

```text
\b(?:earlier|older|other|previous|prior|unsupported|end[- ]of[- ](?:life|support)|eol)\b[^\n]{0,160}?\b(?:versions?|series|releases?|branch(?:es)?|lines?)\b[^\n]{0,120}?\b(?:not|never)\s+(?:been\s+)?(?:evaluated|assessed|tested|investigated|checked|analy[sz]ed)\b

\b(?:versions?|series|releases?|branch(?:es)?)\b[^\n.]{0,60}?\b(?:unsupported|out of support|end[- ]of[- ](?:life|support|technical support|general support)|eol|eots)\b[^\n.]{0,60}?\b(?:not|never)\s+(?:been\s+)?(?:evaluated|assessed|tested|investigated|checked|analy[sz]ed)\b

\b(?:earlier|older|other|previous|prior|unsupported|eol)\b[^\n.]{0,80}?\b(?:versions?|series|releases?|branch(?:es)?|lines?)\b[^\n.]{0,60}?\b(?:may|might|could|are|is|likely|probably)\s+(?:also\s+)?(?:be\s+)?(?:also\s+)?(?:likely\s+)?(?:affected|vulnerable|impacted)\b
```

- **Not a statement:** the whole sentence, not only the matched part, matches `\bno (other|previous|prior|earlier|older)`. CVE-2025-62711 (wasmtime) is the case: "no other versions ... are affected".
- **Kind `unsupported`:** the sentence matches `unsupported|out of support|end[- ]of|\beol\b|eots`. Otherwise `other`.

**Sentences to test with:**

| CVE | Expected |
|---|---|
| CVE-2025-13473 Django, "Earlier, unsupported Django series ... were not evaluated" | `unsupported` |
| CVE-2023-46589 Tomcat, "Older, EOL versions may also be affected" | `unsupported` |
| CVE-2026-102274 PyJWT, "earlier releases were not checked" | `other` |
| CVE-2026-6790 Jetty, "Other versions may also be affected" | `other` |
| CVE-2025-62711 wasmtime, "no other versions" | none |
| CVE-2025-62611 aiomysql, "client-side settings are not checked before sending" | false match today, without effect because its range starts at 0 |
| CVE-2022-29248 guzzle, "it is not checked" about cookies | false match today |
| CVE-2026-126350 addressable, "Earlier TruffleRuby versions were not tested" | false match, accepted |

A pattern that also excludes the false matches is welcome, if the true ones stay.

**CVEs whose statement is only in the CVE record and NVD:** CVE-2023-28708, CVE-2023-42794, CVE-2024-21733, CVE-2024-24549, CVE-2024-34750, CVE-2024-38286, CVE-2024-52316, CVE-2025-49124, CVE-2025-53506, CVE-2026-118028.

## Things that are easy to get wrong

- **Count releases, not packages.** The design's 818 sweep matches count a product's release and a CVE once. Counted per package they are 1,111.
- **The start `0` is not a line**, but a range from `0` does make lower versions affected, so "below every range" cannot happen there.
- **Do not add the mark to `feed.AffectedPackage` before the union.** Equal ranges from a marked and an unmarked source would become two rows, and could change `material_hash`.
- **Drupal and Packagist** are two ecosystems for one Composer package (`internal/ecosystem/purl.go`). Both need the same mark.
- **The evaluator looks back two minutes** (`cursorRescanWindow`, `internal/alert/evaluator.go`). A long recompute transaction loses alerts.
- **Migration number:** `main` had 000083 as its highest on 2026-12-29. Check again. No semicolons in a migration's comments (`dev/implementation-pitfalls.md` DB-16, multi-statement splitting).

## Limits that Sam set

- Nothing private in the repository: it is public. No raw data, and nothing copied from HeroDevs, which is also not to be used as truth.
- Advisory text may only make an answer more cautious.
- Seed tests with `testutil.SeedCorpus` or store methods, never raw SQL. Keep a test that a supported version outside every range is still `not_affected`.
- Pull requests stay drafts. Do not merge, file issues or comment on GitHub without Sam's explicit go-ahead.
- Before the pull request is ready: `go test ./... -count=1 -timeout=600s`, `golangci-lint run`, the web checks. Without Docker, stop and tell Sam.
- Reviews of the diff: check each finding, fix real ones with a failing test first, record rejected ones with the reason. If three rounds do not converge, tell Sam what keeps coming up.

## Done when

1. Django 3.2.25 is no longer cleared for the 28 advisories of 2026 that say its line was not evaluated, in `/check` and in alerts.
2. The current releases of NetBox, HAPI, Mastodon and Jellyfin get no added `cannot_evaluate`, and the old ones about 31, 0, 3 and 0 CVEs.
3. All paths give the same answer for the same version and rows, and tests prove it.
4. The final report to Sam says what is still cleared wrongly: about 70 of 219 pairs on the old applications (37 to 114), CPE items, and Django CVEs from before the statement existed.

## Next action

Read the design, then write the failing tests for the release line (step 1).
