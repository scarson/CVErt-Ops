# KEV ransomware filter pinned across cursor pages

Follow-up to the CVE list filters `kev_ransomware_use` and `kev_added_since`, from that change's code
review.

## What changed

- `internal/api/cves_test.go`, `TestCVEs_KEVFieldsOnSeededCorpus`: a subtest pages
  `GET /api/v1/cves?limit=2&kev_ransomware_use=true` through every `next_cursor` and asserts the pages
  together hold each of the five seeded ransomware-linked KEV CVEs exactly once. The filter is a plain
  `WHERE` predicate ANDed with the keyset clause, so it already applied on cursor pages; the test pins
  that.
- `dev/plans/2026-12-10-kev-first-class-fields-plan.md` §2.4 says the KEV date members are omitted
  when absent, which is what the API does: `CVEItem`'s nullable scalars use `omitzero` with
  `nullable:"false"` (`dev/implementation-pitfalls.md` API-17, enforced by `TestResponseEncoding`).

## Quality checks

`go test ./internal/api/ -count=1 -run TestCVEs_KEVFieldsOnSeededCorpus` passes.
