# KEV ransomware use is a material_hash input

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (migration 000066).

## What was built

`MaterialFields` (`internal/merge/hash.go`) gains `KEVRansomwareUse`, JSON
`kev_ransomware_use,omitempty`; `canonicalize()` passes `resolved.KEVRansomwareUse`. The KEV dates
are not material (they are `match_inputs_hash` inputs).

## Key implementation decisions

- **`omitempty` on a bool** drops `false` from the hash input, so CVEs without known ransomware use
  keep their stored `material_hash` and do not re-fire alerts. A CVE whose ransomware use is known
  gets a new hash once, when it is next merged (the 000066 cursor reset makes that the next KEV
  run), and so a new `alert_events` row per matching rule; that is the intended signal, since
  ransomware use is a material change in risk.
- **Golden pins:** `internal/merge/testdata/golden_material_hashes.json` was rewritten with
  `UPDATE_GOLDEN_HASHES=1`; the diff is exactly the five golden KEV records with
  `knownRansomwareCampaignUse: "Known"` (CVE-2017-5638, CVE-2018-7600, CVE-2021-44228,
  CVE-2024-23897, CVE-2024-27198). `TestMaterialHash_GoldenCorpusMatchesPins` also holds the hash of
  CVE-2023-23752 (in KEV, ransomware use unknown) as a constant outside the pins file, so a later
  pin rewrite cannot move it unnoticed.

## Quality checks

- `TestComputeMaterialHashKEVRansomwareUse`: the hash of `{Status: published, InCISAKEV: true}`
  equals the value computed by hand from the hash input before the field existed, and setting
  ransomware use changes it.
- `go test ./internal/merge/ -run 'TestMaterialHash_GoldenCorpusMatchesPins|TestComputeMaterialHash|TestIngest_KEV|TestIngest_Rejection'`
  passes; lint on `internal/merge` clean.
