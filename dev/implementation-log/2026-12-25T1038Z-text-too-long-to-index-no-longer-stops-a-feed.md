# Text too long to index no longer stops a feed

## What was built

- `internal/merge/index_bounds.go` holds the length bounds for feed text that goes into an index:
  - An affected package entry whose ecosystem is over 256 bytes is left out, as one whose name is over 1,024 bytes is.
  - A severity, CWE ID, vendor severity or vendor fix state over 256 bytes is left out. Another source's severity is used in place of one that is left out.
  - A record whose CVE ID or source ID is over 512 bytes is refused with `merge.ErrIDTooLong`.
- Each left-out value is logged as a warning with the CVE, the source, its source ID and the value's length.
- The feed handler logs a refused record and goes on to the next. The run succeeds, and its fetch log shows one item fewer stored than fetched.
- The ingest endpoint applies the merge's bounds, answers `cve_id is too long` for a refused CVE ID, and refuses a `source_name` over 256 bytes with 422. A custom feed's `name` has the same bound.
- `.env.example` sets `DATABASE_URL` to the `cvert_ops_app` role and `DATABASE_URL_MIGRATE` to the role that owns the schema. The golang-migrate commands in `CLAUDE.md` and `AGENTS.md` use `DATABASE_URL_MIGRATE`.

## Decisions and gotchas

- **One long value stopped a whole feed.** Before the bounds, a 4,096-byte ecosystem failed its CVE's merge with `index row size 4112 exceeds btree version 4 maximum 2704 for index "cve_affected_packages_check_idx"`. The feed handler stops at the first record that does not merge, so the records after it were not stored, the cursor did not advance, and every later run stopped at the same record.
- **The bounds of one index add up.** `cve_affected_packages_check_idx` holds an ecosystem and a folded name. Folding turns `Ⱥ` from 2 bytes into 3, and in a Turkish locale `I` from 1 into 2, so the name counts double: 2,048 + 256 bytes, plus at most 24 of headers and padding. `cve_sources_pkey` holds a CVE ID, a source name and a source ID: 512 + 256 + 512. A test stores values of exactly these lengths together.
- **Why 256 for an ecosystem.** A watchlist item and a version check request name an ecosystem of at most 64 characters, which are at most 256 bytes. The longest in the OSV golden archive is 33.
- **Values are dropped before the merge resolves fields.** A left-out package used to take part in `material_hash`, `match_inputs_hash` and the search document, so a change to it fired alert rules for a CVE that showed no change, and a search index rebuild, which reads the stored rows, gave a different document. The change hashes, the search document, the first-seen rows and the fix-status view cover the same entries as `cve_affected_packages`. `cve_sources.normalized_json` keeps the source's text.
- **No migration.** The bounds are below what the indexes hold, and the indexes already refuse a longer row, so no stored row can break them. A stored value between a bound and the index limit stays until its CVE is next merged, which then leaves it out.
- **Alert rules still cut a stored ecosystem at 256 characters** (`splitEcosystemSQL`), for the rows stored before the bound. `TestWatchlistPackage_LongEcosystemIsTakenApartOnlySoFar` guards that cut with ecosystems of 2,000 characters. The merge does not store those, so the test merges a short ecosystem and then sets the long one on the row.
- **How the indexes were checked.** Every index on the CVE tables was listed from `pg_indexes` on a migrated database. The CPE, reference and CNA indexes and the `cve_fix_first_seen` key are bounded by a digest or a prefix, and the CNA package key by `maxPackageKeyBytes`.
- **Not bounded: the search document.** A `tsvector` holds at most 1,048,575 bytes. A CVE with about a megabyte of distinct words in its description still fails to merge with `string is too long for tsvector`.
- `cve_vendor_enrichment` accepts only the vendor feeds' source names, so a test of its columns must merge as one of them.

## Quality checks

- The tests of the ecosystem, the feed run and the change hashes failed first with the error above or a moved hash.
- Each bound, refusal and warning was broken in turn, and a test failed each time (the pull request lists them).
- The development start-up was run from a copy of `.env.example` with other ports: `migrate`, `doctor`, `serve` with a registration, an org, a watchlist and an ingest, `worker`, `quota`, `import-bulk`, `rotate-encryption-key`, and golang-migrate `down 1` and `up`. `doctor` reports 12 of 12 checks passed once `serve` has started.
