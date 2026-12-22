# Material change of a CVE, and version answers for PyPI and RubyGems

> **Date:** 2026-12-22
> **Branch:** `claude/material-change-and-version-fixes`

## What was built

| Feature | Files | Description |
|---|---|---|
| Material status and severity | `internal/merge/hash.go`, `internal/merge/resolve.go`, `internal/check/evaluate.go` | `material_hash` takes the status as retracted or active and the severity in lower case. `check.IsRetracted` is the one Go definition of a retracted CVE; the hash, the tombstone, the version check and the fix status view use it |
| Not Defined CVSS metrics | `internal/merge/hash.go` | A `:X` metric is dropped from the hashed vector |
| Description and published date as match inputs | `internal/merge/match_inputs.go` | A change to either re-checks the CVE without moving `material_hash` |
| Package name spelling as a match input | `internal/merge/match_inputs.go` | `material_hash` takes the folded name; substring and full-text conditions read the stored one |
| PyPI local labels | `internal/version`, `internal/check/cna.go` | A version's local label is ignored against a bound without one, in advisory ranges and in CNA entries of `versionType` `python` |
| RubyGems platforms | `internal/version/ecosystem.go` | A platform with an operating system that RubyGems knows is dropped before comparing; another suffix of several parts cannot be evaluated |
| Reference tags | `internal/merge/resolve.go` | A reference keeps the sorted union of its sources' tags |
| EPSS on a rename | `internal/merge/pipeline.go` | A renamed record drops its former ID's score. When alert events move with it, the score date is stamped, so the EPSS run re-checks EPSS-only rules |
| AI summary cache key | `internal/api/ai.go` | The key holds both change hashes, so another description gives another summary |
| Unreadable range in the fix status view | `internal/fixstatus` | A range with no bounds gives `fixed_version_unknown` |

## Key implementation decisions

- **Match inputs changed with the status fix:** status words used to move the hash on nearly every update, and that incidentally ran the rules that read the description or the published date. Without the status churn, a rule on a description that only a later source supplies would never be evaluated for that CVE.
- **`date_modified_source_max` is not a match input:** it moves on almost every update a source sends, so it would run every rule each time. A rule on it is evaluated when something else about the CVE changes.
- **The tombstone reads the resolved status, not the feed's withdrawn flag.** The two could disagree, and every reader outside the merge goes by the status.
- **Bounds keep PEP 440's full order among themselves.** Only the comparison of a version with a bound ignores the label, so a range from `2.5.1+a` to `2.5.1` stays inverted and is refused.
- **An unknown gem platform is not guessed.** Read as a pre-release it would sort below its own release and answer "not affected" for a range that starts there, so a suffix of several parts, or one that names a processor or an operating system, cannot be evaluated. A one-word suffix stays a pre-release. `alpha` is read as the pre-release, not as the DEC Alpha processor.
- **`fixed_version_unknown` covers an unreadable range,** in place of another status value: it already means that the data does not say whether a fix has shipped. This holds for distributions that list only fixes too.
- **A staged EPSS score stays under its own ID on a rename.** Moving it failed on the staging table's key when both IDs had one.

## Gotchas discovered

- **`gofmt` rewrites `''` in a doc comment** to a closing quotation mark, which breaks SQL quoted there.
- **Pinned hashes:** all 71 pins of the golden corpus moved with the status and severity change, and 5 moved again with the CVSS change. The canonical JSON of each hash input was dumped before and after: only `status` and the letter case of `severity` differ in the first step, and only `cvss_v4_vector` in the second.

- **The status churn also refreshed readers that are not evaluators:** the AI summary cache was keyed on `material_hash` alone and depended on it for a changed description.
- **Two generated comparisons found what the examples did not:** 400,000 PyPI cases against `packaging` 26.3 gave no wrong answer; 200,000 RubyGems cases against RubyGems 3.5.22 found platforms that read as pre-releases.

## Quality checks

- **go build ./..., go vet ./internal/...:** clean
- **golangci-lint** on the changed packages: 0 issues
- **Tests:** `internal/merge`, `internal/version`, `internal/check`, `internal/fixstatus` and `internal/mcpserver` in full; new tests of `internal/alert` and the API description guards of `internal/api`; type check and the CVE component tests of `web`. The full packages `internal/alert`, `internal/api` and `internal/store` run in CI.
