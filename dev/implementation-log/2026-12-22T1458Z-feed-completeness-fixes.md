# Feed completeness fixes

> **Date:** 2026-12-22
> **Branch:** `claude/feed-completeness-fixes`

Fixes for records that feeds serve and the application lost, or stored wrongly, without an error.

## What was built

| Feature | Files | Description |
|---|---|---|
| GHSA scores | `internal/feed/ghsa` | An entry with a null vector has no score. GitHub sends 0.0 there, which hid NVD's score in minimum-score searches. |
| NVD window paging | `internal/feed/nvd` | Pages overlap by 100 records, and the walk goes back when `totalResults` falls by more. |
| MSRC late files | `internal/feed/msrc` | Each run reads the last 72 hours of `changes.csv` again. |
| Offset-paged generic feeds | `internal/feed/generic` | The last page leaves an empty cursor, so the next run starts at page 1. |
| Incomplete pages | `internal/feed`, `nvd`, `ghsa` | A body cut between records, or an NVD answer without its array or count, fails the page. |
| Reference URLs | `internal/merge/resolve.go` | A query that Go cannot parse is kept as sent, so gitweb commit links stay distinct. |
| OSV ranges | `internal/feed/osv` | A range whose events cannot be read is stored without bounds, which a check cannot evaluate. |
| EPSS | `internal/store/queries/cves.sql` | The daily update leaves out rejected and withdrawn CVEs. |
| Drupal modules | `internal/ecosystem`, `internal/version` | A Composer item also reads `Packagist:https://packages.drupal.org/8`; `2.5` and `2.5.0` are one Composer version, and `8.x-5.25` and `1.0.x-dev` cannot be evaluated. |

## Key implementation decisions

- **MSRC re-reads a period instead of remembering merged paths.** A second revision on one day keeps the file's timestamp, so a path already merged can have different content. The cost is up to about 1,300 downloads (about 22 minutes, in several jobs) on each daily run in the three days after a Patch Tuesday.
- **Both sides of the Drupal pair read each other**, as Ubuntu's two streams do. `composer.lock` does not say which repository a package came from, and 32 names in OSV's archive have rows under both.
- **The Composer ordering changes apply to all of Packagist**, because an item's own ecosystem decides the ordering for every row it reads. `2.5.0` sorted above a last affected version of `2.5`, which reported an affected version as not affected.
- **A truncated body is told from malformed text by the error's message.** Go gives both the type `*json.SyntaxError`. `internal/feed/truncated_body_test.go` pins it, so a Go release that changes the text fails a test.

## Gotchas discovered

- **Composer versions cannot simply be padded to one length.** A range from `8.0` is written to include `8.0.0-beta10`, and OSV lists it so (GHSA-7fh9-933g-885p). Padding `8.0` to `8.0.0.0` puts the pre-release outside the range. The pinned hash of CVE-2018-7600 caught it. Two versions are given the same length only when both or neither has a suffix.
- **A stored GHSA 0.0 stays until the advisory is ingested again.** The merge recomputes from `cve_sources.normalized_json`. `UPDATE feed_sync_state SET cursor_json = NULL WHERE feed_name = 'ghsa'` makes the next run read every advisory.
- **References are not a `material_hash` input**, so the URL fix moves no hash. The score fix moves ten of the pinned hashes in `internal/merge/testdata/golden_material_hashes.json`.
