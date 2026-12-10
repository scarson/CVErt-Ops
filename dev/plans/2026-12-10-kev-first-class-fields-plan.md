# Plan: CISA KEV ransomware use, date added and due date as first-class CVE fields

Date: 2026-12-10. Author: Claude, for Sam. Status: approved for execution by Sam on 2026-12-10, with the codex plan review findings (`dev/plans/reviews/2026-12-10-feature-plans.codex-review.md`) applied.

## 1. Goal

Make three values from the CISA Known Exploited Vulnerabilities catalogue usable in alert rules (absolute date comparisons) and visible in the API and UI, and make ransomware use and date added filterable in the CVE list (the due date has no list filter, §2.4):

- `kev_ransomware_use` (bool): CISA's `knownRansomwareCampaignUse` is `"Known"`.
- `kev_date_added` (date): when CISA added the CVE to the catalogue.
- `kev_due_date` (date): CISA's remediation due date for federal agencies.

"In KEV and used in ransomware campaigns" is the highest-priority triage tier security teams use, and "added to KEV since a date, for my products" is a common alert rule. The data is already fetched: `internal/feed/kev/adapter.go` (around lines 286–320) parses all three and stores them only as JSON in `cve_vendor_enrichment.enrichment` (`ransomware_use`, `due_date`; `dateAdded` is not stored at all, it only becomes the patch's `DatePublished`/`DateModified`). Nothing can filter or alert on them.

This plan is a prerequisite for the exploitation-tier plan (`dev/plans/2026-12-10-version-check-exploitation-tiers-plan.md`), which ranks ransomware-linked KEV entries first.

## 2. Design

### 2.1 Data

Migration `000066_cve_kev_fields` (number assigned for this plan; see section 6):

- `ALTER TABLE cves ADD COLUMN kev_ransomware_use bool NOT NULL DEFAULT false, ADD COLUMN kev_date_added timestamptz, ADD COLUMN kev_due_date timestamptz`. The dates are calendar dates stored as 00:00 UTC on that date, so the DSL's existing time kind (RFC 3339 values) compares them without a new kind; the API renders them as `YYYY-MM-DD`.
- No new index in this plan: KEV holds about 1,500 CVEs. Evaluation paths that run on candidate IDs do not need one; a whole-corpus dry-run of a rule using only these fields scans `cves`, as a rule on any other unindexed scalar field does today.
- Down migration drops the three columns.
- Existing rows get their values through a forced KEV re-ingest (section 2.5).

### 2.2 Feed and merge

- `feed.CanonicalPatch` (`internal/feed/interface.go`) gains `KEVRansomwareUse *bool`, `KEVDateAdded *time.Time`, `KEVDueDate *time.Time`, with JSON names `kev_ransomware_use`, `kev_date_added`, `kev_due_date` and `omitempty`.
- The KEV adapter sets them from `knownRansomwareCampaignUse == "Known"`, `dateAdded` and `dueDate` (dates parsed as calendar dates; a malformed date leaves the field nil and does not fail the record, matching how `dateAdded` is handled today). Keep the vendor enrichment JSON as it is.
- Merge (`internal/merge/sources.go` `mergeRows` and `internal/merge/resolve.go` `resolve`): `kev_ransomware_use` is true if any source asserts it (same logic as `InCISAKEV`, `anyTrue`); the two dates take the value from any source that supplies one, preferring the earliest `kev_date_added` and the latest `kev_due_date` if two sources disagree (only KEV supplies them today). The three fields follow the KEV source row: whenever `in_cisa_kev` resolves false, all three resolve to false/NULL.
- Not in scope: reconciling CVEs that disappear from the catalogue. The KEV adapter emits patches only for records in the fetched catalogue (`internal/feed/kev/adapter.go`), and nothing today clears `in_cisa_kev` for a removed entry; the new fields behave exactly as `in_cisa_kev` does.
- `UpsertCVE` (`internal/store/queries/cves.sql`), `canonicalize()` (`internal/merge/pipeline.go`), the hand-kept `cveColumns` list and `scanCVERow` (`internal/store/dsl_executor.go`), and `internal/testutil/seed.go` all gain the columns. Regenerate sqlc; follow the CRLF-checkout rule for generated files.
- **Tombstones:** `TombstoneCVE` (`internal/store/queries/cves.sql`, called from `internal/merge/pipeline.go` after the canonical upsert) explicitly clears `in_cisa_kev`. It must clear the three new fields in the same statement. Test: a rejection of a CVE that still has a live KEV source row leaves all four KEV values cleared.
- **Match inputs:** `kev_date_added` and `kev_due_date` can change a rule's match without changing `material_hash`. Add them to `ComputeMatchInputsHash` (`internal/merge/match_inputs.go`), included only when non-nil so the hash of a CVE without KEV dates is unchanged. Test: a date-only correction leaves `material_hash` stable and changes `match_inputs_hash`, which triggers the re-check (PLAN.md §5.3, §10.3).

### 2.3 `material_hash`

- Add `kev_ransomware_use` to `MaterialFields` (`internal/merge/hash.go`), serialised with `omitempty` so a false value adds nothing to the hash input. Effect: hashes of CVEs without ransomware use do not change; each ransomware-linked KEV CVE (several hundred) gets a new hash once, on its next merge, and rules that match it alert once more. Ransomware use going from unknown to known is an escalation worth re-alerting on, and the project has no users, so the one-time re-alert is acceptable.
- The two dates are not material: `kev_date_added` changes together with `in_cisa_kev`, which is already material, and a due-date change alone is not worth a re-alert.
- Update `internal/merge/testdata/golden_material_hashes.json` only for fixtures with ransomware use, and assert in the golden test that a non-ransomware fixture's hash is unchanged.
- Document the field in PLAN.md §5.3 (material change definition).

### 2.4 Alert DSL and API

- DSL (`internal/alert/dsl/field.go`): `kev_ransomware_use` `{kindBool, "cves.kev_ransomware_use", eq}`, `kev_date_added` and `kev_due_date` `{kindTime, "cves.kev_date_added" / "cves.kev_due_date", numericOps, nullable}`. Values are RFC 3339, as for `date_published`; the compiler test shows `kev_date_added gte "2026-12-01T00:00:00Z"` matches a CVE added on 2026-12-01 and `gt` the same value does not. The field descriptions exported for the AI schema say the values are dates at 00:00 UTC. None of the three is added to the narrowing list in `internal/alert/dsl/validator.go` (that list matters only for rules with regex conditions); scalar rules using them are allowed like any other scalar field.
- Add nil-safe accessors to `internal/alert/dsl/accessor.go` only if the post-filter path needs them (it exposes only `cve_id` and description today; it does not).
- `ExportFieldDescriptions()` picks the fields up for the AI natural-language search schema; the AI prompt version changes as a result, which is expected.
- API (`internal/api/cves.go`): `CVEItem` gains `kev_ransomware_use` (bool), `kev_date_added` and `kev_due_date` (date strings `YYYY-MM-DD`, member omitted when absent, following the response-encoding convention for nullable scalars in `dev/implementation-pitfalls.md` API-17). The list endpoint gains filter `kev_ransomware_use=true|false` (parsed like `in_cisa_kev`) and `kev_added_since=YYYY-MM-DD`. The served OpenAPI spec documents them.
- PLAN.md §10.1 field table and §16/Appendix B list parameters updated.

### 2.5 Backfill

The KEV adapter emits the whole catalogue when the catalogue version changes and skips an unchanged catalogue (`internal/feed/kev/adapter.go`, its version cursor). The merge recomputes `cves` from the stored source patches (`cve_sources.normalized_json`), so a backfill that writes only `cves` would be undone by the next merge of the CVE from any feed. The fields must therefore enter through the source patches:

- The migration resets the KEV feed's stored cursor in `feed_sync_state` so that the next KEV run treats the catalogue as changed and re-emits every record. Task 1 finds the exact cursor field and the value that forces a full emit (for example clearing the stored catalogue version), and the migration's comment names it.
- The re-emitted patches carry the new fields, so each KEV `cve_sources` row changes and its CVE is re-merged through the normal pipeline, which also recomputes `material_hash` (section 2.3).
- No SQL backfill of `cves`.
- Test (integration): start from a database holding a KEV source row and cursor written by the current adapter, apply the migration, run the KEV adapter against the golden catalogue, and assert the `cves` fields; then merge the same CVE from another feed's fixture and assert the fields survive.

### 2.6 Frontend

- `web/src/views/CveDetailView.vue` KEV card: show "Used in ransomware campaigns" when true, the date added and the due date.
- `web/src/components/cve/CveResultsTable.vue` (or the list row component): a small ransomware marker beside the KEV marker.
- `CveSearchFilters.vue`: a "KEV only" and "ransomware-linked only" filter pair (there is no KEV filter in the UI today; the API already supports `in_cisa_kev`).
- Regenerate `web/src/lib/api/schema.d.ts` from the served spec as the project does today.
- Vitest tests beside the existing ones (`CveDetailView.test.ts`, `CveResultsTable.test.ts`, `CveSearchView.test.ts`).

### 2.7 Not in scope

KEV `requiredAction` and `notes` as fields, a sort option on the CVE list, relative-date ("last N days") DSL values, reconciling CVEs removed from the catalogue, EPSS changes.

## 3. Tasks

Each task is test-first.

1. **Find the KEV cursor reset** that forces a full catalogue emit (section 2.5), by reading the adapter, its cursor type and its tests; record it in the implementation log.
2. **Migration** (section 2.1, plus the cursor reset of 2.5). Store test: columns exist with defaults; the KEV cursor is reset.
3. **Patch fields and adapter.** Adapter unit tests: a `Known` record sets `KEVRansomwareUse` true and both dates; `Unknown` sets false; malformed dates leave nil. The golden test (`internal/feed/kev/golden_test.go`) asserts the fields on the fixture's five `Known` records.
4. **Merge, upsert, tombstone, match inputs.** Merge unit tests for any-true and the date rules, and for clearing when `in_cisa_kev` resolves false. Integration test through `merge.Ingest` with real KEV fixture data that the `cves` row holds the values. Tombstone test and match-inputs test (section 2.2). Material-hash test per 2.3. The upgrade test of section 2.5.
5. **DSL fields.** Compiler tests for each field and operator, the date-boundary test in 2.4, and an evaluator test using `testutil.SeedCorpus` that a rule `in_cisa_kev eq true AND kev_ransomware_use eq true` matches exactly the seeded ransomware CVEs.
6. **API.** Response fields, filters, OpenAPI. Handler tests with `SeedCorpus`.
7. **Frontend** (section 2.6), with vitest, `npm run lint`, `npm run type-check`.
8. **Docs.** PLAN.md §3.1 (KEV row notes), §5.1 precedence table (new row), §5.3, §10.1, Appendix A `cves` columns.
9. **pitfall-check** skill on the merge and DSL changes.

## 4. Verification

- Targeted while working: `go test ./internal/feed/kev/... ./internal/merge/... ./internal/alert/... ./internal/api/... -count=1 -run '<names>'`; `cd web && npm run test:unit`.
- `golangci-lint run --allow-parallel-runners`.
- Before the PR: `go test ./... -count=1 -timeout=600s` once.

## 5. Risks

- Hash churn: covered by `omitempty` and the golden test.
- `cveColumns`/`scanCVERow` drift: the DSL executor test must read a seeded CVE with the new fields set.

## 6. Execution notes

- Branch from local `dev`; PR to `dev`. New code files start with two `ABOUTME:` lines.
- Migration number: before opening the PR, rebase on `origin/dev`; if `000066` is taken, renumber to the next free number.
- Add an entry to `dev/implementation-log/` per commit, as `dev/implementation-log/README.md` describes.
- Run the `schema-review` skill on the migration before writing it.
