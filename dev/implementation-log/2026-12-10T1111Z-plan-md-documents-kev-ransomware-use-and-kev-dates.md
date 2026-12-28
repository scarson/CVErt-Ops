# PLAN.md documents KEV ransomware use and KEV dates

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

PLAN.md now describes the three fields as the code has them:

- §3.1 (feed table): the CISA KEV row names the three values it supplies and the source fields
  (`knownRansomwareCampaignUse == "Known"`, `dateAdded`, `dueDate`; a malformed date is absent).
- §4.3 (canonical CVE record): the three columns, with their meaning for a CVE not in KEV.
- §5.1 (source precedence table): two rows. Ransomware use is true if any source asserts it; the
  earliest date added and the latest due date win; all three are false/NULL whenever
  `in_cisa_kev` resolves false, and a tombstone clears them with `in_cisa_kev`.
- §5.3 (material change definition): `kev_ransomware_use` is material and left out of the hash
  input when false; the two dates are not material. The match-inputs paragraph lists the KEV dates
  as inputs to `match_inputs_hash` (UTC `YYYY-MM-DD`, left out when absent).
- §8.1 (search): the `kev_ransomware_use` and `kev_added_since` filters of `GET /api/v1/cves`, and
  the three members on list items and the detail response. Appendix B points to §8.1 for the
  list endpoint's filters, and §16 lists no endpoint parameters, so neither changed.
- §10.1 (DSL field table): `kev_ransomware_use` (bool, `eq`), `kev_date_added` and `kev_due_date`
  (datetime, numeric operators, a CVE without the date matches no comparison).
- Appendix A.2 (`cves`): the columns, a note on storage, no index, and the backfill through the
  KEV cursor; A.4 (migration order) lists 000066.

## Decisions

- §4.3 and A.4 were not named in the task. Both list `cves` columns or migrations one by one, so
  leaving the new ones out would make them incomplete.
- The DSL rows use the table's existing type name `datetime`, not the code's `kindTime`.

## Gotchas

- The regex guardrail text in §10.2 says a condition on "a date with `gt`, `gte` or `eq`" narrows
  the candidates. `narrowingOps` in `internal/alert/dsl/validator.go` lists only
  `date_published` and `date_modified_source_max`, so a `kev_date_added gte` condition does not
  satisfy the guardrail. PLAN.md was left as it is; whether the KEV dates should narrow is a
  question for Sam.

## Quality checks

- Docs-only change; no tests run. Each statement was checked against the code:
  `internal/merge/resolve.go`, `internal/merge/hash.go`, `internal/merge/match_inputs.go`,
  `internal/store/queries/cves.sql` (tombstone), `internal/alert/dsl/field.go`,
  `internal/api/cves.go` and `migrations/000066_cve_kev_fields.up.sql`.
