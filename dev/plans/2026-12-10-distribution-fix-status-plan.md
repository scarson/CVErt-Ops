# Plan: fix status per Linux distribution release, with dated provenance

Date: 2026-12-10. Author: Claude, for Sam. Status: approved for execution by Sam on 2026-12-10, with the codex plan review findings (`dev/plans/reviews/2026-12-10-feature-plans.codex-review.md`) applied.

## 1. Goal

On a CVE, show for each distribution release that has data (Debian 12, Ubuntu 24.04, Alpine v3.20, RHEL 9 and so on) whether the fix has shipped, which package version fixes it, when it shipped, and whose date that is. While a release is still unfixed, show how many days have passed since the CVE was published. Most self-hosted users run distribution packages, and "is my Ubuntu fixed yet" is the question they ask; the version check (`internal/check`) answers it for one known version, but nothing answers it for a CVE.

Today the data mostly exists but is not presented:

- OSV distribution advisories (Debian, Ubuntu, Alpine, Red Hat RHSA errata and others) land as `cve_affected_packages` rows with an ecosystem such as `Debian:12`, `Ubuntu:24.04:LTS` or `Red Hat:enterprise_linux:9::baseos`. The merged rows carry no source and no date (`internal/merge/sources.go` keeps one copy per identical range). Each advisory's own rows and its `published`/`modified` dates are kept in `cve_sources.normalized_json` (the marshalled `CanonicalPatch`), one `cve_sources` row per advisory.
- Red Hat's Security Data API sends per-product `package_state[]` (`fix_state`: Not affected, Fix deferred, Affected, Out of support scope, Will not fix, Under investigation) and `affected_release[]` (fixed advisory per product). They are stored only in `cve_vendor_enrichment.enrichment` (`internal/feed/redhat/adapter.go`); `affected_release[].release_date` is not parsed.
- `cve_sources.ingested_at` is reset whenever a row's JSON changes (`internal/store/queries/cves.sql`), so the time CVErt Ops first saw a fix is not recorded anywhere.
- `dev/plans/2026-11-13-redhat-unfixed-package-states-proposal.md` (reading Red Hat's unfixed states in the version check; its fix-only answer was built, the unfixed-state table was deferred) is related but separate: this plan only displays states and does not change version-check verdicts.

## 2. Design

### 2.1 Recording when a fix was first seen

Migration `000069_cve_fix_first_seen` (number assigned for this plan; see section 6):

```sql
CREATE TABLE cve_fix_first_seen (
  cve_id text NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
  ecosystem text NOT NULL,
  package_name text NOT NULL,
  fixed_version text NOT NULL,
  first_seen_at timestamptz NULL  -- NULL: the fix was present before tracking began
);
-- Unique key on a digest, because ecosystem, package_name and fixed_version are
-- unbounded feed text and a btree key over them can exceed the index row limit.
CREATE UNIQUE INDEX CONCURRENTLY cve_fix_first_seen_key_uq
  ON cve_fix_first_seen (cve_id, text_key_digest(ecosystem || E'\x1f' || package_name || E'\x1f' || fixed_version));
```

The SQL above is a sketch for the schema-review skill; it decides the final form (separator, a stored digest column versus an expression index, whether the concurrent index needs its own migration file per the project's `-- migrate:no-transaction` rule). Fixed requirements:

- `text_key_digest` (migration `000060_reference_url_digest`, used by `cve_references` and `cve_affected_cpes`) keys the row, never a btree over the raw text columns. Regression test through the merge with a `fixed_version` longer than the btree row limit (over 3 KB).
- `first_seen_at` is nullable. The migration seeds one row for every distribution fixed row already in `cve_affected_packages`, with `first_seen_at = NULL`, meaning "present before tracking began". Rows the merge inserts after that get `now()`. No `system_settings` marker.
- Global table (CVE corpus data), no RLS, no `org_id`, grants as for other global CVE tables (follow the latest grant migration's pattern).
- Package names stored as in `cve_affected_packages`; whether to store the folded name is the schema reviewer's call, but lookups must use the same folding the check index uses.
- The merge (`canonicalize()` in `internal/merge/pipeline.go`) inserts one row per resolved affected-package row whose ecosystem is a distribution (`internal/ecosystem` `distros` set) and that has a `fixed` version, in one `INSERT ... SELECT FROM unnest(...) ON CONFLICT DO NOTHING` per CVE, inside the merge's existing transaction and advisory lock. Rows from withdrawn source rows are not inserted (they contribute nothing to the merge). Rows are never updated or deleted by the ordinary merge, so `first_seen_at` is the first time any source showed that fix.
- **Late CVE-ID binding.** When the merge renames an advisory's key to a CVE ID or resolves a collision between two IDs (the rename and collision paths in `internal/merge/pipeline.go`, around lines 635–704, which move `cve_sources` and child rows), it moves `cve_fix_first_seen` rows to the surviving CVE ID too. On a key conflict it keeps the earliest observation, with NULL counting as earliest. Test both paths.
- Retention: none needed beyond the CVE's own lifetime (cascade).

### 2.2 Red Hat adapter

- Parse `affected_release[].release_date` and keep it in the enrichment JSON for each release entry. No change to verdicts or `cve_affected_packages`.
- Existing enrichment rows lack the date until Red Hat re-sends the CVE. Do not force a re-ingest: those releases show `fixed_at_source: "unknown"` (or a later source from 2.3) until then. Test assembly with an enrichment row in the current stored shape (no `release_date`).

### 2.3 Endpoint

`GET /api/v1/cves/{cve_id}/fix-status` (authenticated like the other `/cves` routes, not org-scoped). Response:

```json
{
  "cve_id": "CVE-2026-1234",
  "cve_status": "PUBLISHED",
  "published": "2026-10-01T00:00:00Z",
  "releases": [
    {
      "distribution": "Debian",
      "release": "12",
      "ecosystem": "Debian:12",
      "status": "fixed",
      "lists_fixes_only": false,
      "packages": [
        {
          "name": "openssl",
          "package_kind": "binary",
          "source": "osv",
          "status": "fixed",
          "fixed_version": "3.0.15-1~deb12u1",
          "fixed_at": "2026-10-04T00:00:00Z",
          "fixed_at_source": "distribution_advisory",
          "advisory_ids": ["DSA-5800-1"]
        }
      ],
      "days_unfixed": null
    }
  ],
  "sources_unavailable": []
}
```

`cve_status` is `cves.status` in the case the feed sent, such as `PUBLISHED` from MITRE; the endpoint does not change its case.

- **Statuses** per package: `fixed`, `fixed_version_unknown` (an OSV range with `last_affected` but no `fixed`: the distribution says which versions are affected but not which one fixes it), `affected_no_fix` (a range with no fixed or last-affected version, from distributions that list unfixed issues), `not_affected`, `fix_deferred`, `will_not_fix`, `out_of_support`, `under_investigation` (the last five from Red Hat `package_state`). Release `status` is the worst of its packages in the order `affected_no_fix`, `under_investigation`, `fix_deferred`, `will_not_fix`, `out_of_support`, `fixed_version_unknown`, `fixed`, `not_affected`.
- **Package entries are per source.** Red Hat `package_state` names source packages; OSV rows name binary packages. Do not merge them into one entry by name: each package entry carries `source` (`osv` or `redhat`) and `package_kind` (`binary` or `source`), and the same name from both sources gives two entries.
- **`fixed_at` and its source**, in this order:
  1. `distribution_advisory`: the `published` date of the earliest fix advisory carrying that fixed version, where the advisory ID is a distribution fix advisory (prefixes `DSA-`, `DLA-`, `USN-`, `RHSA-`, `ALSA-`, `RLSA-`, `SUSE-SU-`, `openSUSE-SU-`; put the list in one place in `internal/ecosystem` or beside the existing per-CVE prefix list in `internal/check/advisory.go`), or Red Hat's `release_date`.
  2. `first_seen`: `cve_fix_first_seen.first_seen_at`, when it is not NULL.
  3. Otherwise `fixed_at` is null and `fixed_at_source` is `unknown` (this includes fixes present before tracking began, whose `first_seen_at` is NULL).
  Never present a per-CVE tracker record's `published` date (for example a `DEBIAN-CVE-...` or `UBUNTU-CVE-...` record) as a fix date: those carry the CVE's date, not the fix's.
- **`days_unfixed`**: for a release whose status is `affected_no_fix`, `under_investigation` or `fix_deferred`, whole days from the CVE's `date_published` to now; otherwise null.
- **`lists_fixes_only`**: from `ecosystem.ListsFixesOnly`. The UI uses it to say that the absence of a package in that distribution is not evidence of "not affected". The endpoint never infers `not_affected` from absence.
- **Releases** come from distribution ecosystems found in the CVE's `cve_sources` rows (OSV) and from Red Hat enrichment products (`package_state[].cpe`/product name and `affected_release[]`), mapped to a distribution and release label. Ubuntu Pro and other sub-streams keep their own entries, labelled as `internal/ecosystem` names them.
- **`sources_unavailable`**: names of sources whose row exists but could not be parsed (malformed JSON); the rest of the answer is still returned.
- Data is read in one read-only transaction: the CVE row, its `cve_sources` rows for OSV and Red Hat (withdrawn rows excluded, as the merge excludes them), its `cve_vendor_enrichment` Red Hat row, and its `cve_fix_first_seen` rows. Assembly is a pure function, tested on its own.
- Unknown CVE: 404. A CVE with no distribution data: 200 with `releases: []`. A rejected or withdrawn CVE: 200 with `cve_status` set to its status and `releases: []`. The response always carries `cve_status`.
- **Scoped API keys:** `GET /cves/{cve_id}/fix-status` is **allowed** for `watch`-scope keys (from `dev/plans/2026-12-10-scoped-api-keys-plan.md`, if merged first). Add the route to that plan's route inventory with disposition `allow`. If the inventory does not exist when this branch rebases, note it in the PR.

### 2.4 Frontend

- `web/src/views/CveDetailView.vue`: a "Fix status by distribution" section, collapsed when there are more than 10 releases, grouped by distribution, showing status, fixed version, date with its source ("distribution advisory", "first seen by CVErt Ops", or "date unknown"), and "not fixed, day N" for unfixed releases. Show the fixes-only note for distributions that set `lists_fixes_only`.
- Regenerate `web/src/lib/api/schema.d.ts`; vitest tests beside `CveDetailView.test.ts`.

### 2.5 Not in scope

Changing version-check verdicts; Red Hat binary-to-source package mapping; SUSE CSAF VEX; notifications when a release's fix ships (a natural follow-up alert type, not built here).

## 3. Tasks

Each task is test-first.

1. **schema-review** skill on 2.1, then the migration, including the seed of existing distribution fixed rows with NULL `first_seen_at`. Store test: insert-once semantics, cascade on CVE delete, the seed (a migration test with a pre-existing fixed row).
2. **Merge writes first-seen rows.** Test through `merge.Ingest` with real OSV distribution fixtures (the OSV golden fixtures or `testutil.SeedCorpus`): a fixed distro row creates a first-seen row; a second merge does not change `first_seen_at`; a non-distro ecosystem creates none; a withdrawn source row creates none; a `fixed_version` over 3 KB is stored without an index error; the rename and collision paths move rows and keep the earliest (NULL earliest).
3. **Red Hat `release_date`.** Adapter test from the Red Hat golden fixture.
4. **Fix-advisory prefixes and status mapping.** Pure functions with table tests, including the tracker-record rule in 2.3.
5. **Assembly.** Pure function from the read data to the response; table tests for each status (including `fixed_version_unknown`), the ordering, the three `fixed_at` sources (including NULL `first_seen_at`), `days_unfixed`, sub-streams, malformed source JSON, separate OSV and Red Hat entries for the same package name, a rejected CVE, and a Red Hat enrichment row without `release_date`.
6. **Endpoint.** Huma route beside `get-cve-sources` in `internal/api/cves.go`, OpenAPI spec, handler tests with `SeedCorpus` (pick a seeded CVE with Debian/Ubuntu and Red Hat data; if none has both, test each separately).
7. **Frontend** (2.4), with vitest, `npm run lint`, `npm run type-check`.
8. **Docs.** PLAN.md: §4.2 table list and Appendix A for the new table, Appendix B route, and a short subsection under §9 or §8 describing the fix-status view and its date provenance. Note in `dev/plans/2026-11-13-redhat-unfixed-package-states-proposal.md` that Red Hat package states are now displayed (one sentence, plan file name).
9. **pitfall-check** skill on the merge change.

## 4. Verification

- Targeted: `go test ./internal/merge/... ./internal/feed/redhat/... ./internal/api/... ./internal/store/... -count=1 -run 'FixStatus|FirstSeen|RedHat'`; `cd web && npm run test:unit`.
- `golangci-lint run --allow-parallel-runners`.
- Before the PR: `go test ./... -count=1 -timeout=600s` once.

## 5. Risks

- Merge cost: one extra batched insert per CVE merge. Measure the merge benchmark or a timed `SeedCorpus` run before and after and record it in the implementation log; if the insert adds more than 10% to merge time, stop and report instead of optimising blind.
- Volume: Red Hat's OSV rows are numerous (hundreds of thousands of fixed ranges); the table grows to a similar size. That is acceptable for a keyed table; note the estimate in the implementation log.

## 6. Execution notes

- Branch from local `dev`; PR to `dev`. New code files start with two `ABOUTME:` lines.
- Migration number: before opening the PR, rebase on `origin/dev`; if `000069` is taken, renumber to the next free number.
- Add an entry to `dev/implementation-log/` per commit, as `dev/implementation-log/README.md` describes.
