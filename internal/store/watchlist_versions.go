// ABOUTME: Decides which watchlist items with a version match which CVEs, by the version check's own rules.
// ABOUTME: Everything that matches a watchlist to CVEs calls it, so alerts, dry runs, digests and event listings agree.
package store

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// WatchlistVersionItem is a live watchlist package item with a version.
type WatchlistVersionItem struct {
	ID          uuid.UUID
	WatchlistID uuid.UUID
	Ecosystem   string
	PackageName string
	Namespace   sql.NullString
	Version     string
	CreatedAt   time.Time
}

// WatchlistVersionMatch is an item with a version that matches a CVE. Verdict is
// check.VerdictAffected or, with a reason, check.VerdictCannotEvaluate.
type WatchlistVersionMatch struct {
	Item    WatchlistVersionItem
	Verdict string
	Reason  check.Reason
}

// WatchlistVersionMatches returns, for each of cveIDs, the live items with a version of the
// org's watchlists that match it: those for which the version check would list the CVE as
// affected or not possible to evaluate. A CVE without a match has no entry. The CVE's status is
// not read: callers leave out rejected and withdrawn CVEs themselves.
//
// It reads in tx, which must have app.org_id set to orgID or RLS bypassed, and only the rows
// of cveIDs for listed packages. The items are read last, so one added meanwhile, whose
// package rows were not read, gives no match rather than a wrong one.
//
// It holds every match in memory, so it is for the CVEs of one page. VersionMatchedCVEs is for
// any number of CVEs.
func WatchlistVersionMatches(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string) (map[string][]WatchlistVersionMatch, error) {
	in, err := readVersionInputs(ctx, tx, orgID, watchlistIDs, cveIDs, time.Time{})
	if err != nil {
		return nil, err
	}
	matches, err := check.Matches(ctx, in.checked, in.data)
	if err != nil {
		return nil, fmt.Errorf("compare watchlist versions: %w", err)
	}
	byCVE := make(map[string][]WatchlistVersionMatch)
	for i, item := range in.items {
		for _, m := range matches[i] {
			byCVE[m.AdvisoryID] = append(byCVE[m.AdvisoryID], WatchlistVersionMatch{Item: item, Verdict: m.Verdict, Reason: m.Reason})
		}
	}
	return byCVE, nil
}

// versionMatchPage is how many CVEs VersionMatchedCVEs reads the rows of at a time.
const versionMatchPage = 5000

// VersionMatchedCVEs returns those of cveIDs for which WatchlistVersionMatches finds a match
// with an item that was added after addedAfter, or with any item when that is zero.
func VersionMatchedCVEs(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string, addedAfter time.Time) (map[string]bool, error) {
	matched := make(map[string]bool)
	for page := range slices.Chunk(cveIDs, versionMatchPage) {
		in, err := readVersionInputs(ctx, tx, orgID, watchlistIDs, page, addedAfter)
		if err != nil {
			return nil, err
		}
		found, err := check.MatchedAdvisories(ctx, in.checked, in.data)
		if err != nil {
			return nil, fmt.Errorf("compare watchlist versions: %w", err)
		}
		maps.Copy(matched, found)
	}
	return matched, nil
}

// versionInputs are the items with a version that name a package of some CVEs, the same items
// as the version check takes them, and the rows it compares them with.
type versionInputs struct {
	items   []WatchlistVersionItem
	checked []check.Item
	data    check.Candidates

	// The rows as read, by the key of their package.
	packages map[check.PackageKey][]check.PackageRow
	cnaRows  map[string][]check.CNARow
}

// readVersionInputs reads what decides which of the org's live items with a version, added to
// the watchlists after addedAfter, match which of cveIDs.
func readVersionInputs(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string, addedAfter time.Time) (versionInputs, error) {
	if len(watchlistIDs) == 0 || len(cveIDs) == 0 {
		return versionInputs{}, nil
	}
	packages, names, err := readVersionedPackageRows(ctx, tx, orgID, watchlistIDs, cveIDs)
	if err != nil {
		return versionInputs{}, err
	}
	cnaRows, err := readVersionedCNARows(ctx, tx, orgID, watchlistIDs, cveIDs)
	if err != nil {
		return versionInputs{}, err
	}
	if len(packages) == 0 && len(cnaRows) == 0 {
		return versionInputs{}, nil
	}
	keys := make([]string, 0, len(cnaRows))
	for key := range cnaRows {
		keys = append(keys, key)
	}
	filter := sq.And{sq.Or{
		sq.Expr(ecosystem.FoldedNameSQL("wi.ecosystem", "wi.package_name")+" = ANY(?)", pq.Array(names)),
		sq.Expr(ecosystem.PackageKeyForSQL("wi.ecosystem", "wi.package_name")+" = ANY(?)", pq.Array(keys)),
	}}
	if !addedAfter.IsZero() {
		filter = append(filter, sq.Expr("wi.created_at > ?", addedAfter))
	}
	items, err := readVersionItems(ctx, tx, orgID, watchlistIDs, filter)
	if err != nil {
		return versionInputs{}, err
	}

	return newVersionInputs(items, packages, cnaRows), nil
}

// newVersionInputs returns the inputs that compare items with the rows read for their packages.
func newVersionInputs(items []WatchlistVersionItem, packages map[check.PackageKey][]check.PackageRow, cnaRows map[string][]check.CNARow) versionInputs {
	checked := make([]check.Item, len(items))
	for i, item := range items {
		checked[i] = check.Item{Package: &check.PackageRef{Ecosystem: item.Ecosystem, Name: item.PackageName}, Version: item.Version}
	}
	lookups := check.KeysFor(checked)
	data := check.Candidates{
		Packages:       make([]check.KeyRows[check.PackageRow], len(lookups.Packages)),
		CNAPackageKeys: make([]check.KeyRows[check.CNARow], len(lookups.CNAPackageKeys)),
	}
	for i, key := range lookups.Packages {
		data.Packages[i].Rows = packages[key]
	}
	for i, key := range lookups.CNAPackageKeys {
		data.CNAPackageKeys[i].Rows = cnaRows[key]
	}
	return versionInputs{items: items, checked: checked, data: data, packages: packages, cnaRows: cnaRows}
}

// packagesMatching returns, for each of cveIDs, the packages with a version of the org's
// watchlists that match it, each package and version once: two spellings that the check reads as
// one package count as one, and the first in byte order is named. A CVE without a match has no entry.
// It decides and reads as WatchlistVersionMatches does.
func packagesMatching(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string) (map[string]MatchedPackages, error) {
	in, err := readVersionInputs(ctx, tx, orgID, watchlistIDs, cveIDs, time.Time{})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(in.items, func(a, b WatchlistVersionItem) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.PackageName, b.PackageName), cmp.Compare(a.Version, b.Version))
	})
	seen := make(map[[2]string]bool, len(in.items))
	items := slices.DeleteFunc(in.items, func(item WatchlistVersionItem) bool {
		identity := [2]string{ecosystem.PackageKeyFor(item.Ecosystem, item.PackageName), item.Version}
		known := seen[identity]
		seen[identity] = true
		return known
	})
	in = newVersionInputs(items, in.packages, in.cnaRows)
	matching, err := check.ItemsByAdvisory(ctx, in.checked, in.data, maxMatchedPackages)
	if err != nil {
		return nil, fmt.Errorf("compare watchlist versions: %w", err)
	}
	byCVE := make(map[string]MatchedPackages, len(matching))
	for cveID, m := range matching {
		packages := make([]MatchedPackage, len(m.First))
		for i, match := range m.First {
			item := items[match.Item]
			packages[i] = MatchedPackage{
				Ecosystem: item.Ecosystem, PackageName: item.PackageName, Version: item.Version,
				Verdict: match.Verdict, Reason: match.Reason, FixedVersion: match.FixedVersion,
			}
		}
		byCVE[cveID] = MatchedPackages{Packages: packages, Total: m.Total}
	}
	return byCVE, nil
}

// VersionMismatches returns those of cveIDs that match none of the rule's watchlists: they
// match no item without a version, and VersionMatchedCVEs finds none with one. The rule
// must have a watchlist, and cveIDs are CVEs that its query selected. It reads in tx, as
// WatchlistVersionMatches does.
//
// It takes several statements. tx must keep them to one state of the watchlists, by one
// snapshot or by a lock on their rows: if an item is replaced between two of them by the same
// package with, or without, a version, neither statement can see an item for it.
func VersionMismatches(ctx context.Context, tx *sql.Tx, rule *dsl.CompiledRule, cveIDs []string) (map[string]bool, error) {
	undecided, err := matchingOnlyByVersion(ctx, tx, rule, cveIDs)
	if err != nil {
		return nil, err
	}
	matched, err := VersionMatchedCVEs(ctx, tx, rule.OrgID, rule.WatchlistIDs, undecided, time.Time{})
	if err != nil {
		return nil, err
	}
	mismatches := make(map[string]bool)
	for _, id := range undecided {
		if !matched[id] {
			mismatches[id] = true
		}
	}
	return mismatches, nil
}

// NamedVersionMatches returns the packages with a version that match each of cveIDs, as a payload
// names them, and the CVEs that VersionMismatches returns, from one reading of the versioned items.
// The conditions of VersionMismatches apply. It decides every version for every CVE, so it is for
// few CVEs.
func NamedVersionMatches(ctx context.Context, tx *sql.Tx, rule *dsl.CompiledRule, cveIDs []string) (named map[string]MatchedPackages, mismatches map[string]bool, err error) {
	named, err = packagesMatching(ctx, tx, rule.OrgID, rule.WatchlistIDs, cveIDs)
	if err != nil {
		return nil, nil, err
	}
	mismatches = make(map[string]bool)
	var others []string
	for _, id := range cveIDs {
		if _, ok := named[id]; !ok {
			others = append(others, id)
		}
	}
	if len(others) == 0 {
		return named, mismatches, nil
	}
	unmatched, err := matchingOnlyByVersion(ctx, tx, rule, others)
	if err != nil {
		return nil, nil, err
	}
	for _, id := range unmatched {
		mismatches[id] = true
	}
	return named, mismatches, nil
}

// matchingOnlyByVersion returns those of cveIDs that match no item without a version of the
// rule's watchlists, so that only an item with a version can match them.
func matchingOnlyByVersion(ctx context.Context, tx *sql.Tx, rule *dsl.CompiledRule, cveIDs []string) ([]string, error) {
	var ids []string
	err := queryEach(ctx, tx, sq.Select("cves.cve_id").From("cves").
		Where("cves.cve_id = ANY(?)", pq.Array(cveIDs)).
		Where(sq.ConcatExpr("NOT ", rule.MatchesWithoutVersion())),
		func(rows *sql.Rows) error {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read CVEs that need a version decision: %w", err)
	}
	return ids, nil
}

// WatchlistVersionChange is what a change of a watchlist's items with a version means for the
// CVEs of their packages.
type WatchlistVersionChange struct {
	Matched []string // CVEs that an added item matches
	Named   []string // CVEs that name the package of an added or removed item
}

// WatchlistVersionChanges returns the CVEs that the items with a version added to or removed
// from the org's watchlist after since concern. It reads in tx, which must have RLS bypassed.
func WatchlistVersionChanges(ctx context.Context, tx *sql.Tx, orgID, watchlistID uuid.UUID, since time.Time) (WatchlistVersionChange, error) {
	var change WatchlistVersionChange
	err := queryEach(ctx, tx, sq.Expr(`SELECT DISTINCT cve_id FROM (`+dsl.ChangedVersionCandidatesSQL()+`) changed`, watchlistID, orgID, since, watchlistID, orgID, since),
		func(rows *sql.Rows) error {
			var cveID string
			if err := rows.Scan(&cveID); err != nil {
				return err
			}
			change.Named = append(change.Named, cveID)
			return nil
		})
	if err != nil {
		return change, fmt.Errorf("read CVEs of changed watchlist versions: %w", err)
	}
	matched, err := VersionMatchedCVEs(ctx, tx, orgID, []uuid.UUID{watchlistID}, change.Named, since)
	if err != nil {
		return change, err
	}
	change.Matched = slices.Collect(maps.Keys(matched))
	return change, nil
}

// readVersionedPackageRows reads the package rows of cveIDs that a version check of the
// watchlists' items reads, by the check's package key, and the distinct folded names among
// them.
func readVersionedPackageRows(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string) (map[check.PackageKey][]check.PackageRow, []string, error) {
	byKey := make(map[check.PackageKey][]check.PackageRow)
	seen := make(map[string]bool)
	var names []string
	err := queryEach(ctx, tx, sq.Expr(`
SELECT cap.cve_id, cap.ecosystem, cap.package_name, COALESCE(cap.range_type, ''), COALESCE(cap.introduced, ''),
       COALESCE(cap.fixed, ''), COALESCE(cap.last_affected, ''), COALESCE(cap.unassessed_versions, ''),
       `+ecosystem.FoldedNameSQL("cap.ecosystem", "cap.package_name")+`
FROM cve_affected_packages cap
WHERE cap.cve_id = ANY(?) AND `+dsl.VersionedPackageMatchSQL("cap"), pq.Array(cveIDs), pq.Array(watchlistIDs), orgID),
		func(rows *sql.Rows) error {
			var row check.PackageRow
			var folded string
			if err := rows.Scan(&row.CVEID, &row.Ecosystem, &row.PackageName, &row.RangeType, &row.Introduced,
				&row.Fixed, &row.LastAffected, &row.UnassessedVersions, &folded); err != nil {
				return err
			}
			key := check.PackageKey{Ecosystem: row.Ecosystem, Name: folded}
			byKey[key] = append(byKey[key], row)
			if !seen[folded] {
				seen[folded] = true
				names = append(names, folded)
			}
			return nil
		})
	if err != nil {
		return nil, nil, fmt.Errorf("read packages of versioned watchlist items: %w", err)
	}
	return byKey, names, nil
}

// readVersionedCNARows reads the CNA rows of cveIDs that a version check of the watchlists'
// items reads, by package key.
func readVersionedCNARows(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, cveIDs []string) (map[string][]check.CNARow, error) {
	byKey := make(map[string][]check.CNARow)
	err := queryEach(ctx, tx, sq.Expr(`
SELECT cna.cve_id, cna.package_key, cna.versions
FROM cve_cna_affected cna
WHERE cna.cve_id = ANY(?) AND `+dsl.VersionedPackageKeyMatchSQL("cna"), pq.Array(cveIDs), pq.Array(watchlistIDs), orgID),
		func(rows *sql.Rows) error {
			var row check.CNARow
			var key string
			var versions []byte
			if err := rows.Scan(&row.CVEID, &key, &versions); err != nil {
				return err
			}
			var err error
			if row.Versions, err = decodeCNAVersions(row.CVEID, versions); err != nil {
				return err
			}
			byKey[key] = append(byKey[key], row)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read CNA entries of versioned watchlist items: %w", err)
	}
	return byKey, nil
}

// readVersionItems reads the org's live items with a version of the watchlists that satisfy
// filter, a condition on wi, in ID order.
func readVersionItems(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, watchlistIDs []uuid.UUID, filter sq.Sqlizer) ([]WatchlistVersionItem, error) {
	where, args, err := filter.ToSql()
	if err != nil {
		return nil, fmt.Errorf("read versioned watchlist items: %w", err)
	}
	var items []WatchlistVersionItem
	err = queryEach(ctx, tx, sq.Expr(`
SELECT wi.id, wi.watchlist_id, wi.ecosystem, wi.package_name, wi.namespace, wi.version, wi.created_at
`+dsl.VersionedItemsSQL()+` AND `+where+` ORDER BY wi.id`, append([]any{pq.Array(watchlistIDs), orgID}, args...)...),
		func(rows *sql.Rows) error {
			var item WatchlistVersionItem
			if err := rows.Scan(&item.ID, &item.WatchlistID, &item.Ecosystem, &item.PackageName, &item.Namespace, &item.Version, &item.CreatedAt); err != nil {
				return err
			}
			items = append(items, item)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read versioned watchlist items: %w", err)
	}
	return items, nil
}

// queryEach runs a statement with ? placeholders in tx and calls scan for each of its rows.
func queryEach(ctx context.Context, tx *sql.Tx, stmt sq.Sqlizer, scan func(*sql.Rows) error) error {
	query, args, err := stmt.ToSql()
	if err != nil {
		return err
	}
	if query, err = sq.Dollar.ReplacePlaceholders(query); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
