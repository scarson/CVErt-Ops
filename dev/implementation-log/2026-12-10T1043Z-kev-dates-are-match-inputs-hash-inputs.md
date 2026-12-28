# KEV dates are match_inputs_hash inputs

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

`ComputeMatchInputsHash` (`internal/merge/match_inputs.go`) takes the resolved KEV date added and
due date and adds them to the hashed document as `kev_date_added` and `kev_due_date`, each the UTC
calendar date (`YYYY-MM-DD`), omitted when nil. `canonicalize()` passes `resolved.KEVDateAdded` and
`resolved.KEVDueDate`.

## Key implementation decisions

- **Why the dates are here and not in `material_hash`:** a date correction can change whether an
  alert rule on the date matches, but it is not a change to the vulnerability. Through
  `match_inputs_hash` it stamps `date_match_inputs_changed`, so the CVE is re-checked against rules
  without firing rules whose match did not change.
- **Omitted when nil**, so the stored hash of every CVE without KEV dates is unchanged and those CVEs
  are not re-checked once. `TestComputeMatchInputsHash_EmptyIsStable` now pins the empty-input hash
  (`4db6e08c...`, computed from the code before the change) next to the existing non-empty pin in
  `TestComputeMatchInputsHash_PinnedValue`; both pass unchanged.
- **Date form, not a full timestamp.** KEV dates are calendar dates stored as 00:00 UTC
  (`feed.CanonicalPatch` contract), so the date is the whole value; the UTC conversion keeps a
  driver's zone choice from moving the hash.

## Quality checks

`go test ./internal/merge/ -run 'TestComputeMatchInputsHash|TestCanonical|TestIngest_KEV|TestIngest_MatchInputs|TestIngest_Rejection'`
passes. New: `TestComputeMatchInputsHash_KEVDates` (each date moves the hash, the two dates are not
interchangeable, pinned serialisation) and `TestIngest_KEVDateCorrectionRechecksWithoutMaterialChange`
(a due-date-only correction of the real KEV record of CVE-2021-44228 leaves `material_hash` and
`date_modified_canonical` alone, moves `match_inputs_hash` and stamps `date_match_inputs_changed`).
Lint on `internal/merge`: clean.
