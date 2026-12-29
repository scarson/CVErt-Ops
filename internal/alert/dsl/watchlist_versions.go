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
// version check of items reads, check.KeysFor's package keys, and the watchlist of the item.
// items is a FROM and WHERE clause that reads watchlist_items as wi, such as
// VersionedItemsSQL, whose placeholders it has. The items name no distribution.
//
// The test for a name, which every package item has, makes the planner expect one item in 200,
// and so hash the rows (implementation-pitfalls.md DB-30).
func versionedPackagesSQL(items string) string {
	return `SELECT item.ecosystem, ` + ecosystem.FoldedNameSQL("item.ecosystem", "item.package_name") + ` AS name, item.watchlist_id
                  FROM (
                      SELECT unnest(` + ecosystem.ReleaseStreamsSQL("wi.ecosystem") + `) AS ecosystem, wi.package_name, wi.watchlist_id
                      ` + items + `
                        AND (wi.package_name IS NOT NULL)::int = 1
                  ) item`
}

// packageKeysSQL selects the CNA package key of each of items, check.KeysFor's CNA package
// keys, and the watchlist of the item. items is a FROM and WHERE clause that reads package items
// as wi, whose placeholders it has. An item of a distribution gives a key that no CNA row has.
func packageKeysSQL(items string) string {
	return `SELECT ` + ecosystem.PackageKeyForSQL("wi.ecosystem", "wi.package_name") + ` AS package_key, wi.watchlist_id
                  ` + items + `
                    AND (wi.package_name IS NOT NULL)::int = 1`
}

// VersionedPackageMatchSQL is the condition under which a version check of some
// VersionedItemsSQL item reads the cve_affected_packages row aliased pkg. Its placeholders
// are VersionedItemsSQL's.
func VersionedPackageMatchSQL(pkg string) string {
	return `((` + pkg + `.ecosystem, ` + ecosystem.FoldedNameSQL(pkg+".ecosystem", pkg+".package_name") + `) IN (
              SELECT wanted.ecosystem, wanted.name FROM (` + versionedPackagesSQL(VersionedItemsSQL()) + `) wanted
          )) IS TRUE`
}

// VersionedPackageKeyMatchSQL is the condition under which a version check of some
// VersionedItemsSQL item reads the cve_cna_affected row aliased cna. Its placeholders are
// VersionedItemsSQL's.
func VersionedPackageKeyMatchSQL(cna string) string {
	return packageKeyMatchSQL(cna, VersionedItemsSQL())
}

// packageKeyMatchSQL is the condition under which the cve_cna_affected row aliased cna names,
// by its package URL, the package of one of items. items is as in packageKeysSQL.
func packageKeyMatchSQL(cna, items string) string {
	return cna + `.package_key IS NOT NULL
          AND (` + cna + `.package_key IN (
              SELECT wanted.package_key FROM (` + packageKeysSQL(items) + `) wanted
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
	return versionCandidatesSQL("cve_id", VersionedItemsSQL()), []any{ids, orgID, ids, orgID}
}

// versionCandidatesSQL selects columns, of cve_id and watchlist_id, for each CVE that names the
// package of one of items, with that item's watchlist. items is as in versionedPackagesSQL, and
// its placeholders are needed twice.
func versionCandidatesSQL(columns, items string) string {
	return `
    SELECT ` + columns + ` FROM (` + versionedPackagesSQL(items) + `) wanted
    JOIN cve_affected_packages cap ON cap.ecosystem = wanted.ecosystem
     AND ` + ecosystem.FoldedNameSQL("cap.ecosystem", "cap.package_name") + ` = wanted.name
    UNION ALL
    ` + packageKeyCVEsSQL(columns, items) + `
`
}

// packageKeyCVEsSQL selects columns, of cve_id and watchlist_id, for each CVE whose CNA names, by
// its package URL, the package of one of items, with that item's watchlist. items is as in
// packageKeysSQL.
func packageKeyCVEsSQL(columns, items string) string {
	return `SELECT ` + columns + ` FROM (` + packageKeysSQL(items) + `) wanted
    JOIN cve_cna_affected cna ON cna.package_key = wanted.package_key`
}

// ChangedVersionCandidatesSQL selects each CVE that names the package of an item with a version
// added to or removed from a watchlist after a time. The placeholders ? are the watchlist ID, its
// org's ID and the time, and all are needed twice. IDs can repeat. It needs RLS bypassed.
func ChangedVersionCandidatesSQL() string {
	return versionCandidatesSQL("cve_id", `FROM watchlist_items wi
                  WHERE wi.version IS NOT NULL
                    AND wi.watchlist_id = ?
                    AND wi.org_id = ?
                    AND GREATEST(wi.created_at, wi.deleted_at) > ?`)
}

// HoldsVersions returns a condition that holds when some watchlist of the rule holds an item
// with a version. A CVE that Where selects is then only a candidate: store.VersionMismatches
// says which of them do not match.
func (c *CompiledRule) HoldsVersions() sq.Sqlizer {
	if len(c.WatchlistIDs) == 0 {
		return sq.Expr("FALSE")
	}
	return sq.Expr(`EXISTS (SELECT 1 `+VersionedItemsSQL()+`)`, pq.Array(c.WatchlistIDs), c.OrgID)
}

// MatchesWithoutVersion returns the condition, on the cves row, that the CVE matches an item
// without a version of the rule's watchlists, which must not be none.
func (c *CompiledRule) MatchesWithoutVersion() sq.Sqlizer {
	plain := plainWatchlistExpr(c.WatchlistIDs, c.OrgID, true)
	return sq.Expr(plain.sql, plain.args...)
}
