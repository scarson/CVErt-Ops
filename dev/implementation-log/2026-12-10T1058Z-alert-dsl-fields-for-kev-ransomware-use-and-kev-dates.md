# Alert DSL fields for KEV ransomware use and KEV dates

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

- `internal/alert/dsl/field.go`: `kev_ransomware_use` (boolean, `eq` only, as `in_cisa_kev`),
  `kev_date_added` and `kev_due_date` (time kind, `gt`/`gte`/`lt`/`lte`/`eq`/`neq`, nullable, as
  `date_published`). Values are RFC 3339; the stored dates are calendar dates at 00:00 UTC.
- `internal/ai/schema.go`: the natural-language search prompt lists the three fields (through
  `ExportFieldDescriptions()`) and has two notes: ransomware use is CISA KEV's known ransomware
  campaign use, and the KEV dates are at 00:00 UTC. The prompt version hash changes as a result; no
  test pins its value.

## Decisions

- None of the three fields narrows the candidates of a regex rule (`narrowingOps` in
  `internal/alert/dsl/validator.go` is unchanged). `TestValidate_RegexNeedsANarrowingCondition`
  has rows that pin this.
- No nil-safe accessors were added: post-filters cover only `cve_id` and `description_primary`
  regexes, and the KEV fields are compared in SQL, where a NULL date matches no comparison
  (including `neq`), as for `date_published`.
- The frontend has no hard-coded DSL field list (`web/src` has no rule-builder field metadata), so
  nothing there needs the fields.

## Quality checks

- `go test ./internal/alert/dsl/` passes (whole package), including the new
  `kev_fields_test.go` tests: each operator compiles to the right SQL with a time parameter,
  disallowed operators are refused by Validate and Compile, value types are checked, and the field
  descriptions carry type, operators and nullability.
- `go test ./internal/alert/ -run TestKEVFields` passes. `TestKEVFields_DateComparisons` runs
  activation scans on seeded rows: `kev_date_added gte "2026-12-01T00:00:00Z"` matches the CVE
  added on 2026-12-01 and `gt` does not; a CVE with no KEV dates (and no `date_published`) matches
  no date comparison. `TestKEVFields_SeededCorpus` runs on `testutil.SeedCorpus`:
  `in_cisa_kev eq true AND kev_ransomware_use eq true` matches exactly CVE-2017-5638,
  CVE-2018-7600, CVE-2021-44228, CVE-2024-23897 and CVE-2024-27198, the complement matches the
  other five KEV records, and `kev_date_added eq "2021-11-03T00:00:00Z"` matches CVE-2017-5638 and
  CVE-2018-7600.
- `go test ./internal/ai/...` passes, including `TestBuildSchemaDescription_KEVFieldNotes`.
- `go build ./...`; `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/ai/...`
  reports 0 issues. The pitfall-check skill on the DSL and schema change found no issues.
