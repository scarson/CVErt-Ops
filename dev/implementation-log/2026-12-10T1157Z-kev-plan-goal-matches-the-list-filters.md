# KEV plan goal matches the list filters

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns), third review round.

## What changed

`dev/plans/2026-12-10-kev-first-class-fields-plan.md` §1 Goal said all three KEV values become
filterable in the CVE list, but §2.4 (Alert DSL and API) adds list filters only for ransomware use
(`kev_ransomware_use`) and date added (`kev_added_since`). The goal now says all three are usable in
alert rules and visible in the API and UI, and that ransomware use and date added are filterable in
the CVE list, with no list filter for the due date.

## Quality checks

Documentation only; no tests run.
