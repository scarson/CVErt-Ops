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
| Incomplete pages | `internal/feed`, `nvd`, `ghsa`, `generic` | A body cut between records, or an NVD answer without its array or count, fails the page. A generic JSON feed's page fails at any cut; a cut before the next-page cursor read as the last page. |
| GHSA cursor | `internal/feed/ghsa` | The next run starts 15 minutes before the last response's `Date`, not before this host's time. |
| Reference URLs | `internal/merge/resolve.go` | A query that Go cannot parse is kept as sent, so gitweb commit links stay distinct. |
| OSV ranges | `internal/feed/osv` | A range whose events cannot be read is stored without bounds, which a check cannot evaluate. |
| EPSS | `internal/store/queries/cves.sql` | The daily update leaves out rejected and withdrawn CVEs. |
| Drupal modules | `internal/ecosystem`, `internal/version` | A Composer item also reads `Packagist:https://packages.drupal.org/8`; `2.5` and `2.5.0` are one Composer version, and `8.x-5.25` and `1.0.x-dev` cannot be evaluated. |

## Key implementation decisions

- **MSRC re-reads a period instead of remembering merged paths.** A second revision on one day keeps the file's timestamp, so a path already merged can have different content. The cost is up to about 1,300 downloads (about 22 minutes, in several jobs) on each daily run after a Patch Tuesday, until a file stamped more than three days later is merged.
- **Both sides of the Drupal pair read each other**, as Ubuntu's two streams do. `composer.lock` does not say which repository a package came from, and 32 names in OSV's archive have rows under both.
- **The Composer ordering changes apply to all of Packagist**, because an item's own ecosystem decides the ordering for every row it reads. `2.5.0` sorted above a last affected version of `2.5`, which reported an affected version as not affected.
- **A truncated body is told from malformed text by the error's message.** Go gives both the type `*json.SyntaxError`. `internal/feed/truncated_body_test.go` pins it, so a Go release that changes the text fails a test.

## Gotchas discovered

- **A short Composer bound means two different things.** As an upper bound, `8.3` is the release 8.3.0, so `8.3.0-beta1` is below it. As an introduced bound, `8.0` names a release line whose pre-releases are in the range: OSV lists `8.0.0-beta10` as affected from `8.0` (GHSA-7fh9-933g-885p), and the pinned hash of CVE-2018-7600 depends on it. `internal/version` therefore orders versions exactly as Composer does and lowers only a one- or two-number introduced bound. Padding just one side, or only when both sides have a suffix, gives an order that contradicts itself.
- **Composer refuses suffixes that the comparison library sorts.** `1.5.7c`, `6.0.0-GM` and `1.0.0-preview1` have no order in Composer, and the library puts the first two below their release and the last above it. They answer `invalid_version`. Seven of the 22,127 Packagist bounds in OSV's archive that day are refused this way.
- **A stored GHSA 0.0 stays until the advisory is ingested again.** The merge recomputes from `cve_sources.normalized_json`. `UPDATE feed_sync_state SET cursor_json = NULL WHERE feed_name = 'ghsa'` makes the next run read every advisory.
- **References are not a `material_hash` input**, so the URL fix moves no hash. The score fix moves ten of the pinned hashes in `internal/merge/testdata/golden_material_hashes.json`.
- **NVD serves a date window in order of publication**, not of `lastModified` (one response read on 2026-12-22). A record that leaves the window can come from any position, and one modified inside the window keeps its place. The walk relies on neither: it compares counts, and records that enter the window hide as many departures between the same two requests.
