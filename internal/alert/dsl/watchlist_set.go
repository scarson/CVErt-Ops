// ABOUTME: Builds the set of CVEs that match a set of watchlists, for statements over thousands of changed CVEs.
// ABOUTME: Scheduled digests use it; it matches by the same conditions as a rule's watchlists.
package dsl

import (
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// WatchlistCVESetSQL returns a subquery that lists the IDs of the CVEs in the relation
// source (a table or CTE name with a cve_id column) that match at least one live item of
// the watchlists in the org, and its arguments, with ? placeholders. Items with a version are
// left out: the caller adds the CVEs store.WatchlistVersionMatches finds for them. For the other
// items it selects the same CVEs as the condition Compile builds for a rule's watchlists; it is written for a source
// of thousands of CVEs, for which that condition would look each CVE up. No watchlists give
// an empty set.
//
// IDs can repeat, and an ID from a CVE item or from a CNA's package URL need not be in source: use the result only as
// the right side of IN over source. source becomes part of the SQL text, so it must be a
// constant of the caller, never input.
//
// orgID is in every read of watchlist_items, because digests run with RLS bypassed. The
// packages and the CPEs are read only for lists that hold an item of that type. The source can
// be the whole corpus, so watchlistsPackageNameSQL and watchlistsCPEStartSQL first rule out
// the packages with no item's name and the CPEs that start as no item does.
func WatchlistCVESetSQL(source string, watchlistIDs []uuid.UUID, orgID uuid.UUID) (string, []any) {
	ids := pq.Array(watchlistIDs)
	return `
    SELECT wi.cve_id ` + liveItemsSQL("cve") + `
    UNION ALL
    SELECT cap.cve_id FROM ` + source + ` src
    JOIN cve_affected_packages cap ON cap.cve_id = src.cve_id
    CROSS JOIN LATERAL ` + coveringEcosystemsSQL("cap") + `
    WHERE EXISTS (SELECT 1 ` + plainPackageItemsSQL() + `)
      AND ` + watchlistsPackageNameSQL("cap") + `
      AND ` + watchlistsPackageMatchSQL("cap") + `
    UNION ALL
    ` + packageKeyCVEsSQL("cve_id", plainPackageItemsSQL()) + `
    UNION ALL
    SELECT cac.cve_id FROM ` + source + ` src
    JOIN cve_affected_cpes cac ON cac.cve_id = src.cve_id
    WHERE EXISTS (SELECT 1 ` + liveItemsSQL("cpe") + `)
      AND ` + watchlistsCPEStartSQL("cac") + `
      AND ` + watchlistsCPEMatchSQL("cac") + `
`, []any{ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID, ids, orgID}
}
