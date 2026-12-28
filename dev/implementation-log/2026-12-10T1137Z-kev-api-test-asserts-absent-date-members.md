# KEV API test asserts absent date members

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`). The reviewer noted that the list
check in `TestCVEs_KEVFieldsOnSeededCorpus` compared `item["kev_date_added"]` with nil, which holds
both for an absent member and for an explicit JSON `null`, so it did not test that the API omits
the dates for a CVE not in KEV (`dev/implementation-pitfalls.md` API-17, nullable scalars are
omitted, not null).

## What changed

`internal/api/cves_test.go`, `TestCVEs_KEVFieldsOnSeededCorpus`:

- The list subtest checks both dates with the two-value map lookup: where the expected value is
  absent it requires the member to be missing, otherwise it compares the value.
- A subtest `detail omits KEV dates for a CVE not in KEV` decodes the raw detail body of
  CVE-2026-111497 into a map and asserts `kev_ransomware_use` is present and false and both date
  members are absent.

## Tests

The stricter checks pass against the current encoding. Break-test: with `omitzero` removed from the
`kev_date_added` and `kev_due_date` tags of `CVEItem` (so both encode as `null`), the list and the
detail subtests fail on both members; `internal/api/cves.go` was restored with `git checkout`.

## Quality checks

- `go test ./internal/api/ -count=1 -run TestCVEs_KEVFieldsOnSeededCorpus` passes (8 subtests).
- `golangci-lint run --allow-parallel-runners ./internal/api/...` is clean.
