# PLAN.md Appendix A names migration 66 as latest

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`).

## What changed

`PLAN.md` Appendix A's opening sentence said the `migrations/` directory holds 65 up/down pairs,
the latest `000065_change_date_keyset_indexes`. It now says 66 pairs, the latest
`000066_cve_kev_fields`, which matches the directory (66 `.up.sql` and 66 `.down.sql` files). The
other statement of migration order, A.4 (the dependency-ordered list), already ends with 000066.

## Quality checks

Documentation only; no tests run.
