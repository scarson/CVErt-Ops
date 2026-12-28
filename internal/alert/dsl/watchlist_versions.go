// ABOUTME: Builds the SQL that selects CVEs which name the package of a watchlist item with a version.
// ABOUTME: Such a CVE is a candidate only: SQL cannot order versions, so store.WatchlistVersionMatches decides.
package dsl

import (
	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// VersionedItemsSQL reads the live package items, aliased wi, that have a version, of a set of
// watchlists. The placeholders are the watchlist IDs and the org ID.
func VersionedItemsSQL() string {
	return liveItemsSQL("package") + `
                    AND wi.version IS NOT NULL`
}

// versionedPackagesSQL selects the ecosystem and folded name of each stored package that a
// version check of the VersionedItemsSQL items reads: check.KeysFor's package keys. The items
// name no distribution. Its placeholders are VersionedItemsSQL's.
//
// The test for a name, which every package item has, makes the planner expect one item in 200,
// and so hash the rows (implementation-pitfalls.md DB-30).
func versionedPackagesSQL() string {
	return `SELECT item.ecosystem, ` + ecosystem.FoldedNameSQL("item.ecosystem", "item.package_name") + ` AS name
                  FROM (
                      SELECT unnest(` + ecosystem.ReleaseStreamsSQL("wi.ecosystem") + `) AS ecosystem, wi.package_name
                      ` + VersionedItemsSQL() + `
                        AND (wi.package_name IS NOT NULL)::int = 1
                  ) item`
}

// versionedPackageKeysSQL selects the CNA package key of each VersionedItemsSQL item:
// check.KeysFor's CNA package keys. Its placeholders are VersionedItemsSQL's.
func versionedPackageKeysSQL() string {
	return `SELECT ` + ecosystem.PackageKeyForSQL("wi.ecosystem", "wi.package_name") + ` AS package_key
                  ` + VersionedItemsSQL() + `
                    AND (wi.package_name IS NOT NULL)::int = 1`
}

// VersionedPackageMatchSQL is the condition under which a version check of some
// VersionedItemsSQL item reads the cve_affected_packages row aliased pkg. Its placeholders
// are VersionedItemsSQL's.
func VersionedPackageMatchSQL(pkg string) string {
	return `((` + pkg + `.ecosystem, ` + ecosystem.FoldedNameSQL(pkg+".ecosystem", pkg+".package_name") + `) IN (
              ` + versionedPackagesSQL() + `
          )) IS TRUE`
}

// VersionedPackageKeyMatchSQL is the condition under which a version check of some
// VersionedItemsSQL item reads the cve_cna_affected row aliased cna. Its placeholders are
// VersionedItemsSQL's.
func VersionedPackageKeyMatchSQL(cna string) string {
	return cna + `.package_key IS NOT NULL
          AND (` + cna + `.package_key IN (
              ` + versionedPackageKeysSQL() + `
          )) IS TRUE`
}

// versionCandidateExpr is the condition that a CVE names the package of a live item with a
// version. hasCandidates is as in watchlistExpr: each candidate CVE's rows are looked up.
// Without candidates the set of CVEs is built from the items, through the indexes on package
// names and keys.
func versionCandidateExpr(watchlistIDs []uuid.UUID, orgID uuid.UUID, hasCandidates bool) sqlPart {
	ids := pq.Array(watchlistIDs)
	hasItem := `EXISTS (SELECT 1 ` + VersionedItemsSQL() + `)`
	if !hasCandidates {
		set, args := VersionCandidateSetSQL(watchlistIDs, orgID)
		return sqlPart{sql: `(` + hasItem + ` AND cves.cve_id IN (` + set + `))`, args: append([]interface{}{ids, orgID}, args...)}
	}
	return sqlPart{sql: `(` + hasItem + ` AND (
        EXISTS (
            SELECT 1 FROM cve_affected_packages cap
            WHERE cap.cve_id = cves.cve_id
              AND ` + VersionedPackageMatchSQL("cap") + `
            OFFSET 0
        ) OR EXISTS (
            SELECT 1 FROM cve_cna_affected cna
            WHERE cna.cve_id = cves.cve_id
              AND ` + VersionedPackageKeyMatchSQL("cna") + `
            OFFSET 0
        )))`, args: []interface{}{ids, orgID, ids, orgID, ids, orgID}}
}

// VersionCandidateSetSQL returns a subquery that lists the IDs of the CVEs that name the
// package of at least one live item with a version of the watchlists in the org, and its
// arguments, with ? placeholders. IDs can repeat. No watchlists give an empty set.
func VersionCandidateSetSQL(watchlistIDs []uuid.UUID, orgID uuid.UUID) (string, []any) {
	ids := pq.Array(watchlistIDs)
	return `
    SELECT cap.cve_id FROM (` + versionedPackagesSQL() + `) wanted
    JOIN cve_affected_packages cap ON cap.ecosystem = wanted.ecosystem
     AND ` + ecosystem.FoldedNameSQL("cap.ecosystem", "cap.package_name") + ` = wanted.name
    UNION ALL
    SELECT cna.cve_id FROM (` + versionedPackageKeysSQL() + `) wanted
    JOIN cve_cna_affected cna ON cna.package_key = wanted.package_key
`, []any{ids, orgID, ids, orgID}
}

// MatchesWithoutVersion returns a condition on the cves row that holds when the rule's
// watchlists need no version decision for the CVE: the rule has none, none of them holds an
// item with a version, or an item without one matches. Where the condition is false, a CVE
// that Where selects matches only if store.WatchlistVersionMatches says so.
func (c *CompiledRule) MatchesWithoutVersion() sq.Sqlizer {
	if len(c.WatchlistIDs) == 0 {
		return sq.Expr("TRUE")
	}
	ids := pq.Array(c.WatchlistIDs)
	plain := plainWatchlistExpr(c.WatchlistIDs, c.OrgID, true)
	return sq.Expr(`(NOT EXISTS (SELECT 1 `+VersionedItemsSQL()+`) OR `+plain.sql+`)`,
		append([]any{ids, c.OrgID}, plain.args...)...)
}
