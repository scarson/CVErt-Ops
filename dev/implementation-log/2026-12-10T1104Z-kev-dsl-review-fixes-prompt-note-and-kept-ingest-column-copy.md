# KEV DSL review fixes: prompt note and kept-ingest column copy

Follow-up to the KEV alert DSL fields (`kev_ransomware_use`, `kev_date_added`, `kev_due_date`),
from that commit's code review.

## What changed

- `internal/ai/schema.go`: the natural-language search prompt's note on `kev_ransomware_use` says the
  value is false for every CVE outside KEV, and that "KEV entries without known ransomware use" needs
  `kev_ransomware_use eq false` together with `in_cisa_kev eq true`. Without it a translated rule
  could match nearly the whole corpus. The prompt version hash changes, which nothing pins.
- `internal/alert/kept_ingest_measure_test.go` (build tag `keptingest`): `savedSearchQuery` copies
  `cveColumns` from `internal/store/dsl_executor.go` and must match it; it gains the three KEV
  columns.

## Gotcha

The kept-ingest measurement reads the kept full-ingest database read-only. With the KEV columns in
the copied list it fails against a kept database that has not run migration 000066; measure against a
disposable copy migrated to 000066.

## Quality checks

- `go test ./internal/ai/ -count=1` passes; `TestBuildSchemaDescription_KEVFieldNotes` failed first
  on the missing note.
- `go vet -tags keptingest ./internal/alert/` passes; `golangci-lint` on `internal/ai` and
  `internal/alert`: 0 issues.
